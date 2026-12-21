package server

import (
	"archive/zip"
	"container/heap"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/infrashift/lantern/internal/assert"
)

const maxTaskFiles = 2000

// taskZipBatch is the number of directory entries that one ReadDir call gets for the ZIP walk.
const taskZipBatch = 128

type taskFileEntry struct {
	wsEntry
	Symlink     bool   `json:"symlink"`
	IntentID    int64  `json:"intent_id,omitempty"`
	IntentTitle string `json:"intent_title,omitempty"`
	IntentState string `json:"intent_state,omitempty"`
}

type taskFileListing struct {
	Path      string          `json:"path"`
	Entries   []taskFileEntry `json:"entries"`
	Total     int             `json:"total"`
	Size      int64           `json:"size"`
	Truncated bool            `json:"truncated"`
	Missing   bool            `json:"missing"`
}

// Reject nonportable paths and traversal. Do not clean them without a message.
// All file system access goes through os.Root, and traversal does too.
func taskFilePath(raw string) (string, error) {
	if raw == "" {
		return ".", nil
	}
	if !fs.ValidPath(raw) || strings.ContainsAny(raw, "\\:\x00") || !filepath.IsLocal(raw) {
		return "", errors.New("invalid path")
	}
	return raw, nil
}

func taskFileError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, fs.ErrNotExist):
		writeErr(w, 404, "taskFiles.unavailable")
	case errors.Is(err, fs.ErrPermission):
		writeErr(w, 403, "taskFiles.denied")
	default:
		writeErr(w, 400, "taskFiles.invalidPath")
	}
}

// closeTaskRoot closes root and logs an error. The handlers only read through
// root, so a close error does not change the response.
func closeTaskRoot(root *os.Root) {
	assert.That(root != nil, "task files root must not be nil")
	if err := root.Close(); err != nil {
		log.Printf("[task-files] close root %s: %v", strconv.Quote(root.Name()), err)
	}
}

// closeTaskFile closes f and logs an error. The handlers only read f, so a
// close error does not change the response.
func closeTaskFile(f *os.File) {
	assert.That(f != nil, "task file must not be nil")
	if err := f.Close(); err != nil {
		log.Printf("[task-files] close %s: %v", strconv.Quote(f.Name()), err)
	}
}

// Open the task root through its parent so a task root symlink cannot go out
// of the workspace. Do not keep a task operation lock during a read or a stream.
func (s *Server) openTaskFiles(w http.ResponseWriter, r *http.Request) (*os.Root, *Task, string, bool) {
	id := r.PathValue("id")
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil || n <= 0 || strconv.FormatInt(n, 10) != id {
		writeErr(w, 404, "taskFiles.unavailable")
		return nil, nil, "", false
	}
	t, ok := s.m.Task(id)
	if !ok {
		writeErr(w, 404, "taskFiles.unavailable")
		return nil, nil, "", false
	}
	rel, err := taskFilePath(r.URL.Query().Get("path"))
	if err != nil {
		taskFileError(w, err)
		return nil, nil, "", false
	}
	base, err := os.OpenRoot(s.m.dir)
	if err != nil {
		taskFileError(w, err)
		return nil, nil, "", false
	}
	defer closeTaskRoot(base)
	name := "tasks/" + id
	info, err := base.Lstat(name)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, t, rel, true
	}
	if err != nil {
		taskFileError(w, err)
		return nil, nil, "", false
	}
	if info.Mode()&os.ModeSymlink != 0 {
		taskFileError(w, fs.ErrPermission)
		return nil, nil, "", false
	}
	root, err := base.OpenRoot(name)
	if err != nil {
		taskFileError(w, err)
		return nil, nil, "", false
	}
	return root, t, rel, true
}

func newTaskFileEntry(name string, info fs.FileInfo) taskFileEntry {
	return taskFileEntry{wsEntry: wsEntry{Name: path.Base(name), Path: name, Dir: info.IsDir(), Size: info.Size(), MTime: info.ModTime().UnixMilli()}, Symlink: info.Mode()&os.ModeSymlink != 0}
}

func (s *Server) taskFilesList(w http.ResponseWriter, r *http.Request) {
	root, t, rel, ok := s.openTaskFiles(w, r)
	if !ok {
		return
	}
	out := taskFileListing{Path: rel, Entries: []taskFileEntry{}}
	if rel == "." {
		out.Path = ""
	}
	if root == nil {
		if rel != "." {
			taskFileError(w, fs.ErrNotExist)
			return
		}
		out.Missing = true
		writeJSON(w, 200, out)
		return
	}
	defer closeTaskRoot(root)
	entries, ok := readTaskFileEntries(w, root, t, rel)
	if !ok {
		return
	}
	out.Entries = append(out.Entries, entries...)
	sort.Slice(out.Entries, func(i, j int) bool {
		a, b := out.Entries[i], out.Entries[j]
		if a.Dir != b.Dir {
			return a.Dir
		}
		return a.Name < b.Name
	})
	writeJSON(w, 200, out)
}

// readTaskFileEntries reads the directory rel of root. On an error it writes
// the error response and returns false.
func readTaskFileEntries(w http.ResponseWriter, root *os.Root, t *Task, rel string) ([]taskFileEntry, bool) {
	assert.That(root != nil && t != nil, "task files root and task must not be nil")
	dir, err := root.Open(rel)
	if err != nil {
		taskFileError(w, err)
		return nil, false
	}
	defer closeTaskFile(dir)
	entries, err := dir.ReadDir(-1)
	if err != nil {
		taskFileError(w, err)
		return nil, false
	}
	out := make([]taskFileEntry, 0, len(entries))
	for _, e := range entries {
		info, err := e.Info()
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			taskFileError(w, err)
			return nil, false
		}
		entry := newTaskFileEntry(path.Join(rel, e.Name()), info)
		if rel == "." && entry.Dir && strings.HasPrefix(e.Name(), "i") && t.Store != nil {
			if err := addTaskFileIntent(t, &entry, e.Name()); err != nil {
				writeErr(w, 500, "taskFiles.failed")
				return nil, false
			}
		}
		out = append(out, entry)
	}
	return out, true
}

// addTaskFileIntent adds the intent ID, state and title to the entry of an
// intent directory such as "i42". A name that is not an intent ID changes nothing.
func addTaskFileIntent(t *Task, entry *taskFileEntry, name string) error {
	assert.That(t != nil && t.Store != nil && entry != nil, "task store and entry must not be nil")
	id, ok := intentDirID(name)
	if !ok {
		return nil
	}
	node, err := t.Store.GetNode(id)
	if err != nil {
		return err
	}
	if node == nil || node.Kind != "intent" {
		return nil
	}
	var payload map[string]any
	if err := json.Unmarshal(node.Payload, &payload); err != nil {
		// A payload that is not a JSON object has no title field. The raw text names the intent.
		payload = nil
	}
	entry.IntentID, entry.IntentState = id, node.State
	if title, ok := payload["summary"].(string); ok {
		entry.IntentTitle = title
	}
	if title, ok := payload["title"].(string); ok && entry.IntentTitle == "" {
		entry.IntentTitle = title
	}
	if entry.IntentTitle == "" {
		entry.IntentTitle = rawString(node.Payload)
	}
	return nil
}

// intentDirID returns the intent ID in a directory name such as "i42".
func intentDirID(name string) (int64, bool) {
	id, err := strconv.ParseInt(strings.TrimPrefix(name, "i"), 10, 64)
	return id, err == nil
}

// A bounded min-heap keeps the newest entries over the FULL scan, and the path
// breaks a tie. The counts and the bytes always tell about all files.
type recentTaskFiles []taskFileEntry

func newerTaskFile(a, b taskFileEntry) bool {
	return a.MTime > b.MTime || (a.MTime == b.MTime && a.Path < b.Path)
}
func (h recentTaskFiles) Len() int           { return len(h) }
func (h recentTaskFiles) Less(i, j int) bool { return newerTaskFile(h[j], h[i]) }
func (h recentTaskFiles) Swap(i, j int)      { h[i], h[j] = h[j], h[i] }
func (h *recentTaskFiles) Push(x any) {
	entry, ok := x.(taskFileEntry)
	assert.That(ok, "recent task files heap takes only task file entries")
	*h = append(*h, entry)
}
func (h *recentTaskFiles) Pop() any {
	old := *h
	n := len(old)
	x := old[n-1]
	*h = old[:n-1]
	return x
}

func scanTaskFiles(r *http.Request, root *os.Root) (taskFileListing, error) {
	out := taskFileListing{Entries: []taskFileEntry{}}
	h := recentTaskFiles{}
	err := fs.WalkDir(root.FS(), ".", func(name string, d fs.DirEntry, err error) error {
		if r.Context().Err() != nil {
			return r.Context().Err()
		}
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		info, err := d.Info()
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return nil
		}
		entry := newTaskFileEntry(name, info)
		out.Total++
		out.Size += info.Size()
		if len(h) < maxTaskFiles {
			heap.Push(&h, entry)
		} else if newerTaskFile(entry, h[0]) {
			h[0] = entry
			heap.Fix(&h, 0)
		}
		return nil
	})
	sort.Slice(h, func(i, j int) bool { return newerTaskFile(h[i], h[j]) })
	out.Entries = append(out.Entries, h...)
	out.Truncated = out.Total > maxTaskFiles
	return out, err
}

func (s *Server) taskFilesAll(w http.ResponseWriter, r *http.Request) {
	root, _, _, ok := s.openTaskFiles(w, r)
	if !ok {
		return
	}
	if root == nil {
		writeJSON(w, 200, taskFileListing{Entries: []taskFileEntry{}, Missing: true})
		return
	}
	defer closeTaskRoot(root)
	out, err := scanTaskFiles(r, root)
	if err != nil {
		taskFileError(w, err)
		return
	}
	writeJSON(w, 200, out)
}

func (s *Server) taskFilesServe(w http.ResponseWriter, r *http.Request) {
	root, _, rel, ok := s.openTaskFiles(w, r)
	if !ok {
		return
	}
	if root == nil {
		taskFileError(w, fs.ErrNotExist)
		return
	}
	defer closeTaskRoot(root)
	// Look at the file before the open, so a FIFO or other special file cannot block the handler.
	info, err := root.Stat(rel)
	if err != nil {
		taskFileError(w, err)
		return
	}
	if !info.Mode().IsRegular() {
		writeErr(w, 400, "taskFiles.notFile")
		return
	}
	f, err := root.Open(rel)
	if err != nil {
		taskFileError(w, err)
		return
	}
	defer closeTaskFile(f)
	info, err = f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		writeErr(w, 400, "taskFiles.notFile")
		return
	}
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	switch path.Base(r.URL.Path) {
	case "read":
		writeTextFile(w, rel, f, info.Size())
	case "preview":
		serveTaskFilePreview(w, r, f, rel, info)
	case "download":
		w.Header().Set("Content-Type", "application/octet-stream")
		setFileDisposition(w, "attachment", path.Base(rel))
		http.ServeContent(w, r, path.Base(rel), info.ModTime(), f)
	}
}

// serveTaskFilePreview sends f as an image when its extension and its first
// bytes agree on one of the image types.
func serveTaskFilePreview(w http.ResponseWriter, r *http.Request, f *os.File, rel string, info fs.FileInfo) {
	assert.That(f != nil && info != nil, "preview file and its info must not be nil")
	types := map[string]string{".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".webp": "image/webp", ".gif": "image/gif"}
	want := types[strings.ToLower(path.Ext(rel))]
	buf := make([]byte, 512)
	n, err := f.Read(buf)
	if err != nil && !errors.Is(err, io.EOF) {
		taskFileError(w, err)
		return
	}
	if want == "" || http.DetectContentType(buf[:n]) != want {
		writeErr(w, 415, "taskFiles.notImage")
		return
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		taskFileError(w, err)
		return
	}
	w.Header().Set("Content-Type", want)
	setFileDisposition(w, "inline", path.Base(rel))
	http.ServeContent(w, r, path.Base(rel), info.ModTime(), f)
}

// taskZipDir is one open directory of the ZIP walk.
type taskZipDir struct {
	root    *os.Root
	dir     *os.File
	prefix  string
	entries []fs.DirEntry
	eof     bool
	owned   bool // the walk opened root, so the walk closes it
}

// next returns the next entry of the directory, or nil at the end.
func (d *taskZipDir) next() (fs.DirEntry, error) {
	if len(d.entries) == 0 {
		if d.eof {
			return nil, nil
		}
		entries, err := d.dir.ReadDir(taskZipBatch)
		if err != nil && !errors.Is(err, io.EOF) {
			return nil, err
		}
		d.entries, d.eof = entries, err != nil
		if len(d.entries) == 0 {
			return nil, nil
		}
	}
	e := d.entries[0]
	d.entries = d.entries[1:]
	return e, nil
}

// close closes the directory, and then the root if the walk opened it.
func (d *taskZipDir) close() {
	closeTaskFile(d.dir)
	if d.owned {
		closeTaskRoot(d.root)
	}
}

// openTaskZipDir opens the directory "." of root for the ZIP walk.
func openTaskZipDir(root *os.Root, prefix string, owned bool) (*taskZipDir, error) {
	assert.That(root != nil, "zip walk root must not be nil")
	dir, err := root.Open(".")
	if err != nil {
		return nil, err
	}
	return &taskZipDir{root: root, dir: dir, prefix: prefix, owned: owned}, nil
}

// Each directory gets a nested root. The walk skips symlinks and opens each
// file through the root. It copies each entry directly into the ZIP stream,
// in depth-first order, with a stack in place of recursion.
func writeTaskFilesZip(ctx context.Context, zw *zip.Writer, root *os.Root) error {
	assert.That(zw != nil && root != nil, "zip writer and root must not be nil")
	top, err := openTaskZipDir(root, "", false)
	if err != nil {
		return err
	}
	stack := []*taskZipDir{top}
	defer func() {
		for i := len(stack) - 1; i >= 0; i-- {
			stack[i].close()
		}
	}()
	for len(stack) > 0 {
		cur := stack[len(stack)-1]
		e, err := cur.next()
		if err != nil {
			return err
		}
		if e == nil {
			stack = stack[:len(stack)-1]
			cur.close()
			continue
		}
		child, err := writeTaskZipEntry(ctx, zw, cur, e)
		if err != nil {
			return err
		}
		if child != nil {
			stack = append(stack, child)
		}
	}
	return nil
}

// writeTaskZipEntry adds the entry e of cur to the ZIP. For a directory it
// returns the open subdirectory, which the walk reads next.
func writeTaskZipEntry(ctx context.Context, zw *zip.Writer, cur *taskZipDir, e fs.DirEntry) (*taskZipDir, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	info, err := cur.root.Lstat(e.Name())
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, nil
	}
	name := path.Join(cur.prefix, e.Name())
	// ZIP names must stay relative and portable on Windows too, also when the
	// producer ran on a Unix file system.
	if !portableTaskFileName(name) {
		return nil, nil
	}
	if info.IsDir() {
		return openTaskZipSubdir(zw, cur.root, e.Name(), name)
	}
	if info.Mode().IsRegular() {
		return nil, copyTaskZipFile(zw, cur.root, e.Name(), name, info)
	}
	return nil, nil
}

// portableTaskFileName reports if taskFilePath accepts name.
func portableTaskFileName(name string) bool {
	_, err := taskFilePath(name)
	return err == nil
}

// openTaskZipSubdir writes the ZIP entry of the directory name and opens it for the walk.
func openTaskZipSubdir(zw *zip.Writer, root *os.Root, base, name string) (*taskZipDir, error) {
	sub, err := root.OpenRoot(base)
	if err != nil {
		return nil, err
	}
	if _, err = zw.Create(name + "/"); err != nil {
		closeTaskRoot(sub)
		return nil, err
	}
	dir, err := openTaskZipDir(sub, name, true)
	if err != nil {
		closeTaskRoot(sub)
		return nil, err
	}
	return dir, nil
}

// copyTaskZipFile copies the regular file base of root into the ZIP as name.
func copyTaskZipFile(zw *zip.Writer, root *os.Root, base, name string, info fs.FileInfo) error {
	f, err := root.Open(base)
	if err != nil {
		return err
	}
	defer closeTaskFile(f)
	header, err := zip.FileInfoHeader(info)
	if err != nil {
		return err
	}
	header.Name, header.Method = name, zip.Deflate
	out, err := zw.CreateHeader(header)
	if err != nil {
		return err
	}
	_, err = io.Copy(out, f)
	return err
}

// abortTaskFilesResponse breaks the response, so the client does not get a
// part of a ZIP as a full download. HTTP/1 closes the connection. HTTP/2
// cannot take the connection, so a write deadline in the past resets the stream.
func abortTaskFilesResponse(w http.ResponseWriter) {
	rc := http.NewResponseController(w)
	conn, _, err := rc.Hijack()
	if err == nil {
		if closeErr := conn.Close(); closeErr != nil {
			log.Printf("[task-files] close the connection of a failed ZIP download: %v", closeErr)
		}
		return
	}
	if deadlineErr := rc.SetWriteDeadline(time.Unix(1, 0)); deadlineErr != nil {
		log.Printf("[task-files] cannot stop a failed ZIP download: %v; %v", err, deadlineErr)
	}
}

func (s *Server) taskFilesArchive(w http.ResponseWriter, r *http.Request) {
	root, t, rel, ok := s.openTaskFiles(w, r)
	if !ok {
		return
	}
	if root == nil {
		taskFileError(w, fs.ErrNotExist)
		return
	}
	defer closeTaskRoot(root)
	info, err := root.Lstat(rel)
	if err != nil {
		taskFileError(w, err)
		return
	}
	if !info.IsDir() {
		writeErr(w, 400, "taskFiles.notDirectory")
		return
	}
	sub, err := root.OpenRoot(rel)
	if err != nil {
		taskFileError(w, err)
		return
	}
	defer closeTaskRoot(sub)
	name := path.Base(rel)
	if rel == "." {
		name = fmt.Sprintf("task-%s", t.ID)
	}
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	setFileDisposition(w, "attachment", name+".zip")
	if r.Method == http.MethodHead {
		return
	}
	zw := zip.NewWriter(w)
	if err := writeTaskFilesZip(r.Context(), zw, sub); err != nil {
		// Do not finish a partial ZIP as a good download.
		log.Printf("[task-files] task %s ZIP download failed: %v", t.ID, err)
		abortTaskFilesResponse(w)
		return
	}
	if err := zw.Close(); err != nil {
		log.Printf("[task-files] task %s ZIP close failed: %v", t.ID, err)
		abortTaskFilesResponse(w)
	}
}
