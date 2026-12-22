package server

import (
	"fmt"
	"io"
	"log"
	"mime/multipart"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/infrashift/lantern/internal/assert"
)

// Workspace file manager: browse, view, edit, download, upload and delete in the
// shared work dir (s.m.dir), where all agents write their artifacts. Each path
// stays below the work dir root, and wsResolve refuses a ".." that goes out.
// All routes are behind requireAuth (see Handler()).

const (
	maxWorkspaceRead   = 2 << 20   // 2 MiB: files bigger than this aren't inlined for view/edit (download instead)
	maxWorkspaceUpload = 512 << 20 // 512 MiB per upload request

	// File modes for the folders and files that the workspace API writes.
	workspaceDirMode  = 0o750
	workspaceFileMode = 0o600
)

// screenshotPathPrefix returns the relative folder of the report screenshots,
// with a last path separator.
func screenshotPathPrefix() string {
	return filepath.Join("findings", "screenshots") + string(os.PathSeparator)
}

// wsResolve maps a user-supplied relative path to an absolute path INSIDE the work
// dir. It rejects sensitive internal files (MITM CA private key, JWT keys,
// restore staging) and refuses any symlink traversal outside the workspace root.
func (s *Server) wsResolve(rel string) (string, bool) {
	assert.That(s != nil && s.m != nil && s.m.dir != "", "server work dir must be set")
	base := filepath.Clean(s.m.dir)
	rel = strings.TrimPrefix(strings.TrimSpace(rel), "/")
	clean := filepath.Clean("/" + rel) // e.g. "/a/../../etc" → "/etc" (still rooted at "/")
	relClean := strings.TrimPrefix(filepath.ToSlash(clean), "/")
	if isSensitiveWorkspacePath(relClean) {
		return "", false
	}
	abs := filepath.Clean(filepath.Join(base, clean))
	if abs != base && !strings.HasPrefix(abs, base+string(os.PathSeparator)) {
		return "", false
	}
	if !wsPathConfinedNoSymlink(base, relClean) {
		return "", false
	}
	return abs, true
}

// isSensitiveWorkspacePath reports if rel names an internal file that the
// workspace API must not show: a key, the MITM CA, or restore staging.
func isSensitiveWorkspacePath(rel string) bool {
	if rel == "" {
		return false
	}
	low := strings.ToLower(rel)
	if low == "traffic/_ca" || strings.HasPrefix(low, "traffic/_ca/") {
		return true
	}
	if strings.HasPrefix(low, ".restore-") || low == "jwt.key" || strings.HasSuffix(low, "/jwt.key") {
		return true
	}
	if strings.HasSuffix(low, "mitmproxy-ca.pem") || strings.HasSuffix(low, ".key") {
		return true
	}
	return false
}

// wsPathConfinedNoSymlink reports if no part of rel below base is a symlink,
// and if the resolved path stays below base.
func wsPathConfinedNoSymlink(base, rel string) bool {
	assert.That(base != "", "workspace base must not be empty")
	if rel == "" {
		return true
	}
	realBase, err := filepath.EvalSymlinks(base)
	if err != nil {
		realBase = filepath.Clean(base)
	}
	cur := base
	for _, seg := range strings.Split(rel, "/") {
		if seg == "" || seg == "." {
			continue
		}
		if seg == ".." {
			return false
		}
		// seg has no path separator, so Base gives seg back. It makes clear
		// that each step adds one name.
		cur = filepath.Join(cur, filepath.Base(seg))
		fi, lerr := os.Lstat(cur)
		if lerr != nil {
			if os.IsNotExist(lerr) {
				break
			}
			return false
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return false
		}
	}
	if resolved, rerr := filepath.EvalSymlinks(cur); rerr == nil {
		if resolved != realBase && !strings.HasPrefix(resolved, realBase+string(os.PathSeparator)) {
			return false
		}
	}
	return true
}

// wsRel renders an absolute path back as a workspace-relative path (forward slashes).
func (s *Server) wsRel(abs string) string {
	assert.That(s != nil && s.m != nil, "server manager must not be nil")
	base := filepath.Clean(s.m.dir)
	rel, err := filepath.Rel(base, abs)
	if err != nil || rel == "." {
		return ""
	}
	return filepath.ToSlash(rel)
}

// wsEntry is one entry of a workspace folder list.
type wsEntry struct {
	Name  string `json:"name"`
	Path  string `json:"path"`
	Dir   bool   `json:"dir"`
	Size  int64  `json:"size"`
	MTime int64  `json:"mtime"` // unix millis
}

// GET /api/workspace/list?path=<rel>
func (s *Server) wsList(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	abs, ok := s.wsResolve(r.URL.Query().Get("path"))
	if !ok {
		writeErr(w, 400, "invalid path")
		return
	}
	fi, err := os.Stat(abs)
	if err != nil {
		writeErr(w, 404, "path not found")
		return
	}
	if !fi.IsDir() {
		writeErr(w, 400, "not a directory")
		return
	}
	ents, err := os.ReadDir(abs)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	out := make([]wsEntry, 0, len(ents))
	for _, e := range ents {
		if e.Type()&os.ModeSymlink != 0 {
			continue
		}
		relEntry := s.wsRel(filepath.Join(abs, e.Name()))
		if isSensitiveWorkspacePath(relEntry) {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		out = append(out, wsEntry{
			Name:  e.Name(),
			Path:  relEntry,
			Dir:   e.IsDir(),
			Size:  info.Size(),
			MTime: info.ModTime().UnixMilli(),
		})
	}
	// Directories first, each group sorted by name.
	sort.Slice(out, func(i, j int) bool {
		if out[i].Dir != out[j].Dir {
			return out[i].Dir
		}
		return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name)
	})
	writeJSON(w, 200, map[string]any{"path": s.wsRel(abs), "entries": out})
}

// GET /api/workspace/read?path=<rel> — inline text for view/edit. Binary or oversize
// files return {binary:true}/{too_large:true} with no content (use download instead).
func (s *Server) wsRead(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	abs, ok := s.wsResolve(r.URL.Query().Get("path"))
	if !ok {
		writeErr(w, 400, "invalid path")
		return
	}
	fi, err := os.Stat(abs)
	if err != nil {
		writeErr(w, 404, "file not found")
		return
	}
	if fi.IsDir() {
		writeErr(w, 400, "path is a directory and cannot be read as a file")
		return
	}
	f, err := os.Open(filepath.Clean(abs))
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	defer func() {
		if closeErr := f.Close(); closeErr != nil {
			log.Printf("[workspace] close %s: %v", strconv.Quote(s.wsRel(abs)), closeErr)
		}
	}()
	writeTextFile(w, s.wsRel(abs), f, fi.Size())
}

// POST /api/workspace/write  {path, content} — create/overwrite a text file.
func (s *Server) wsWrite(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	var req struct {
		Path    string `json:"path"`
		Content string `json:"content"`
	}
	if err := decodeBody(w, r, maxFileBodyBytes, "#WriteFileRequest", &req); err != nil {
		writeErr(w, bodyErrorStatus(err), err.Error())
		return
	}
	abs, ok := s.wsResolve(req.Path)
	if !ok || abs == filepath.Clean(s.m.dir) {
		writeErr(w, 400, "invalid path")
		return
	}
	if fi, err := os.Stat(abs); err == nil && fi.IsDir() {
		writeErr(w, 400, "target is a directory")
		return
	}
	if err := os.MkdirAll(filepath.Dir(abs), workspaceDirMode); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if err := os.WriteFile(abs, []byte(req.Content), workspaceFileMode); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "path": s.wsRel(abs)})
}

// POST /api/workspace/mkdir  {path}
func (s *Server) wsMkdir(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	var req struct {
		Path string `json:"path"`
	}
	if err := decodeBody(w, r, defaultAPIMaxBodyBytes, "#PathRequest", &req); err != nil {
		writeErr(w, bodyErrorStatus(err), err.Error())
		return
	}
	abs, ok := s.wsResolve(req.Path)
	if !ok || abs == filepath.Clean(s.m.dir) {
		writeErr(w, 400, "invalid path")
		return
	}
	if err := os.MkdirAll(abs, workspaceDirMode); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "path": s.wsRel(abs)})
}

// DELETE /api/workspace/delete?path=<rel> removes a file or a directory tree
// below the work dir. The API cannot delete the root.
func (s *Server) wsDelete(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	abs, ok := s.wsResolve(r.URL.Query().Get("path"))
	if !ok {
		writeErr(w, 400, "invalid path")
		return
	}
	if abs == filepath.Clean(s.m.dir) {
		writeErr(w, 400, "cannot delete the workspace root directory")
		return
	}
	if _, err := os.Stat(abs); err != nil {
		writeErr(w, 404, "path not found")
		return
	}
	if err := os.RemoveAll(abs); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// GET /api/workspace/download?path=<rel> sends a file for the browser to save.
func (s *Server) wsDownload(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	abs, ok := s.wsResolve(r.URL.Query().Get("path"))
	if !ok {
		writeErr(w, 400, "invalid path")
		return
	}
	fi, err := os.Stat(abs)
	if err != nil || fi.IsDir() {
		writeErr(w, 404, "file not found")
		return
	}
	name := filepath.Base(abs)
	// RFC 5987 filename* keeps non-ASCII names intact; plain filename is the fallback.
	setFileDisposition(w, "attachment", name)
	http.ServeFile(w, r, abs)
}

// GET /api/workspace/preview?path=<rel> sends an image inline for report
// Markdown. Download tells the browser to save the file, but this route tells
// it to show the file. So a report can show a saved browser screenshot with a
// normal Markdown image URL.
func (s *Server) wsPreview(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && s.m != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	rawPath := strings.TrimSpace(r.URL.Query().Get("path"))
	if filepath.IsAbs(rawPath) {
		base := filepath.Clean(s.m.dir)
		if rel, rerr := filepath.Rel(base, filepath.Clean(rawPath)); rerr == nil && !strings.HasPrefix(rel, "..") {
			rawPath = filepath.ToSlash(rel)
		} else {
			writeErr(w, 400, "invalid path")
			return
		}
	}
	abs, ok := s.wsResolve(rawPath)
	if !ok {
		writeErr(w, 400, "invalid path")
		return
	}
	fi, err := os.Stat(abs)
	// Reports use the canonical workspace path
	// findings/screenshots/finding-<node>-step-<n>.png, but the files are in
	// the session folder of each conversation. Find that exact end of the path
	// in the newest session that has it, so the links work in each report.
	if (err != nil || fi.IsDir()) && !filepath.IsAbs(rawPath) {
		if fallback, found := s.findSessionPreview(rawPath); found {
			abs = fallback
			fi, err = os.Stat(abs)
		}
	}
	if err != nil || fi.IsDir() {
		writeErr(w, 404, "file not found")
		return
	}
	ext := strings.ToLower(filepath.Ext(abs))
	if ext != ".png" && ext != ".jpg" && ext != ".jpeg" && ext != ".webp" && ext != ".gif" {
		writeErr(w, 415, "only image previews are supported")
		return
	}
	if s.m.pg.GetBool(settingScreenshotTimestamp, defaultScreenshotTimestamp) {
		rawRel := filepath.ToSlash(strings.TrimPrefix(strings.TrimSpace(rawPath), "/"))
		rel := filepath.ToSlash(s.wsRel(abs))
		if strings.HasPrefix(rawRel, "findings/screenshots/") || strings.HasPrefix(rel, "findings/screenshots/") || strings.Contains(rel, "/findings/screenshots/") {
			// The frontend shows this as a small label at the top right. Use the
			// file mtime, so the label shows the save time, not the view time.
			// A container can use UTC when the host uses China Standard Time.
			// So give the time zone of the report explicitly.
			w.Header().Set("X-Report-Screenshot-Timestamp", reportScreenshotTimestamp(fi.ModTime()))
		}
	}
	w.Header().Set("Content-Disposition", "inline; filename=\""+sanitizeFilename(filepath.Base(abs))+"\"")
	http.ServeFile(w, r, abs)
}

// reportScreenshotTimestamp formats t in the time zone of the reports.
func reportScreenshotTimestamp(t time.Time) string {
	return t.In(time.FixedZone("CST", 8*60*60)).Format("2006-01-02 15:04:05")
}

// findSessionPreview finds the newest session or task file that has the
// screenshot path rawPath.
func (s *Server) findSessionPreview(rawPath string) (string, bool) {
	assert.That(s != nil && s.m != nil, "server manager must not be nil")
	rel := filepath.Clean(strings.TrimPrefix(strings.TrimSpace(rawPath), "/"))
	prefix := screenshotPathPrefix()
	if rel == "." || !strings.HasPrefix(rel, prefix) || strings.Contains(rel, ".."+string(os.PathSeparator)) {
		return "", false
	}
	root := filepath.Clean(s.m.dir)
	var matches []string
	for _, sub := range []string{"sessions", "tasks"} {
		if found, err := filepath.Glob(filepath.Join(root, sub, "*", filepath.FromSlash(rel))); err == nil {
			matches = append(matches, found...)
		}
	}
	if len(matches) == 0 {
		return "", false
	}
	return newestFileIn(root, matches)
}

// archiveFindingScreenshots copies the screenshots that a report names into
// the task workspace. Each browser run has its own session work folder, but
// reports use the portable findings/screenshots/ path on purpose.
func (s *Server) archiveFindingScreenshots(taskID int64, markdown string) error {
	assert.That(s != nil && s.m != nil, "server manager must not be nil")
	if taskID <= 0 {
		return nil
	}
	prefix := screenshotPathPrefix()
	for _, match := range screenshotMarkdownLink.FindAllStringSubmatch(markdown, -1) {
		raw := strings.TrimSpace(match[2])
		rel := filepath.Clean(strings.TrimPrefix(raw, "/"))
		if !strings.HasPrefix(rel, prefix) || strings.Contains(rel, ".."+string(os.PathSeparator)) {
			continue
		}
		target := filepath.Join(s.m.dir, "tasks", fmt.Sprint(taskID), rel)
		if info, err := os.Stat(target); err == nil && !info.IsDir() {
			continue
		}
		source, ok := s.resolveSessionScreenshot(rel)
		if !ok {
			continue
		}
		if err := os.MkdirAll(filepath.Dir(target), workspaceDirMode); err != nil {
			return err
		}
		if err := copyWorkspaceFile(source, target); err != nil {
			return err
		}
	}
	return nil
}

// copyWorkspaceFile copies source to target. It returns the first error of the
// open, the copy, or the close of each file.
func copyWorkspaceFile(source, target string) (err error) {
	assert.That(source != "" && target != "", "source and target must not be empty")
	in, err := os.Open(filepath.Clean(source))
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := in.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	out, err := os.OpenFile(filepath.Clean(target), os.O_WRONLY|os.O_CREATE|os.O_TRUNC, workspaceFileMode)
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := out.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	_, err = io.Copy(out, in)
	return err
}

// newestFileIn gives the newest regular file of matches, which are paths in
// root. It reads through os.Root, so a match can never point out of root.
func newestFileIn(root string, matches []string) (string, bool) {
	assert.That(root != "", "root must not be empty")
	dataRoot, err := os.OpenRoot(root)
	if err != nil {
		return "", false
	}
	defer closeTaskRoot(dataRoot)
	var newest string
	var newestTime int64
	for _, candidate := range matches {
		inside, relErr := filepath.Rel(root, candidate)
		if relErr != nil {
			continue
		}
		info, statErr := dataRoot.Stat(inside)
		if statErr != nil || info.IsDir() {
			continue
		}
		mtime := info.ModTime().UnixNano()
		if newest == "" || mtime > newestTime {
			newest, newestTime = candidate, mtime
		}
	}
	return newest, newest != ""
}

// resolveSessionScreenshot finds the newest session file at the relative path rel.
func (s *Server) resolveSessionScreenshot(rel string) (string, bool) {
	assert.That(s != nil && s.m != nil && rel != "", "server manager and path must be set")
	matches, err := filepath.Glob(filepath.Join(filepath.Clean(s.m.dir), "sessions", "*", rel))
	if err != nil || len(matches) == 0 {
		return "", false
	}
	return newestFileIn(filepath.Clean(s.m.dir), matches)
}

// POST /api/workspace/upload?path=<dir> — multipart form field "file" (one or more).
func (s *Server) wsUpload(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	dirAbs, ok := s.wsResolve(r.URL.Query().Get("path"))
	if !ok {
		writeErr(w, 400, "invalid path")
		return
	}
	if fi, err := os.Stat(dirAbs); err != nil || !fi.IsDir() {
		writeErr(w, 400, "target directory not found")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxWorkspaceUpload)
	if err := r.ParseMultipartForm(32 << 20); err != nil {
		writeErr(w, 400, "failed to parse upload or size limit exceeded: "+err.Error())
		return
	}
	files := r.MultipartForm.File["file"]
	if len(files) == 0 {
		writeErr(w, 400, "missing upload file (form field file)")
		return
	}
	saved := 0
	for _, hdr := range files {
		name := filepath.Base(hdr.Filename) // strip any path component
		if name == "" || name == "." || name == ".." {
			continue
		}
		destAbs, okd := s.wsResolve(filepath.Join(s.wsRel(dirAbs), name))
		if !okd {
			continue
		}
		if err := saveUpload(hdr, destAbs); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		saved++
	}
	writeJSON(w, 200, map[string]any{"uploaded": saved})
}

// saveUpload writes one uploaded file to dest. It returns the first error of
// the open, the copy, or the close of each file.
func saveUpload(hdr *multipart.FileHeader, dest string) (err error) {
	assert.That(hdr != nil && dest != "", "upload header and destination must be set")
	src, err := hdr.Open()
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := src.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	out, err := os.Create(filepath.Clean(dest))
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := out.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	_, err = io.Copy(out, src)
	return err
}

// sanitizeFilename removes the characters that are not safe in the file name
// token of the HTTP header that names the file.
func sanitizeFilename(name string) string {
	name = strings.ReplaceAll(name, "\"", "")
	name = strings.ReplaceAll(name, "\\", "")
	name = strings.ReplaceAll(name, "\n", "")
	name = strings.ReplaceAll(name, "\r", "")
	return name
}
