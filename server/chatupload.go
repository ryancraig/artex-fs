package server

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/infrashift/lantern/db"
	"github.com/infrashift/lantern/internal/assert"
)

// maxChatUpload caps one chat upload request in bytes.
const (
	maxChatUpload       = 128 << 20 // 128 MiB
	maxUploadCollisions = 10000
)

func isSafeChatID(id string) bool {
	if id == "" {
		return false
	}
	for _, r := range id {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '-' {
			continue
		}
		return false
	}
	return true
}

// chatAttachment holds metadata for one uploaded chat file.
type chatAttachment struct {
	Name string `json:"name"`
	Path string `json:"path"`
	Size int64  `json:"size"`
	Abs  string `json:"abs,omitempty"`
}

func resolveChatUploadScope(scope string) (sub string, taskScoped, ok bool) {
	switch scope {
	case "task":
		return "tasks", true, true
	case "session":
		return "sessions", false, true
	case "staging":
		return "drafts", false, true
	default:
		return "", false, false
	}
}

// chatUpload saves uploaded files into the chat directory under uploads/.
func (s *Server) chatUpload(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	sub, taskScoped, ok := resolveChatUploadScope(r.URL.Query().Get("scope"))
	if !ok {
		writeErr(w, 400, "scope must be task / session / staging")
		return
	}
	id := r.URL.Query().Get("id")
	if !isSafeChatID(id) {
		writeErr(w, 400, "invalid id")
		return
	}
	if taskScoped {
		if s.m.ResolveTask(id) == nil {
			writeErr(w, 404, "task not found")
			return
		}
		if !s.engine.beginTaskOperation(id) {
			writeErr(w, http.StatusConflict, "task is being deleted; cannot upload attachments")
			return
		}
		defer s.engine.decInflight(id)
	}
	// isSafeChatID allows no path separators, so Base keeps id the same.
	dir := filepath.Join(s.m.dir, sub, filepath.Base(id), "uploads")
	if err := os.MkdirAll(dir, 0o750); err != nil {
		writeErr(w, 500, "failed to create directory: "+err.Error())
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxChatUpload)
	if err := r.ParseMultipartForm(32 << 20); err != nil {
		writeErr(w, 400, "failed to parse upload or size limit exceeded: "+err.Error())
		return
	}
	files := r.MultipartForm.File["file"]
	if len(files) == 0 {
		writeErr(w, 400, "missing upload file (form field file)")
		return
	}
	out := make([]chatAttachment, 0, len(files))
	for _, hdr := range files {
		name := filepath.Base(hdr.Filename)
		if name == "" || name == "." || name == ".." || strings.ContainsAny(name, `/\`) {
			continue
		}
		dest := uniqueUploadPath(dir, name)
		if err := saveUpload(hdr, dest); err != nil {
			writeErr(w, 500, "save failed: "+err.Error())
			return
		}
		base := filepath.Base(dest)
		out = append(out, chatAttachment{Name: base, Path: "uploads/" + base, Size: hdr.Size, Abs: dest})
	}
	assert.That(out != nil, "attachments slice must not be nil")
	writeJSON(w, 200, map[string]any{"attachments": out})
}

// uniqueUploadPath returns a unique file path inside dir so repeat uploads do
// not overwrite prior files.
func uniqueUploadPath(dir, name string) string {
	assert.That(dir != "" && name != "", "upload dir and filename must not be empty")
	root, err := os.OpenRoot(dir)
	if err != nil {
		return filepath.Join(dir, name)
	}
	defer func() {
		if closeErr := root.Close(); closeErr != nil {
			log.Printf("[upload] close root %s: %v", strconv.Quote(dir), closeErr)
		}
	}()
	if _, statErr := root.Stat(name); os.IsNotExist(statErr) {
		return filepath.Join(dir, name)
	}
	ext := filepath.Ext(name)
	stem := strings.TrimSuffix(name, ext)
	for i := 1; i <= maxUploadCollisions; i++ {
		cand := fmt.Sprintf("%s-%d%s", stem, i, ext)
		if _, statErr := root.Stat(cand); os.IsNotExist(statErr) {
			return filepath.Join(dir, cand)
		}
	}
	assert.That(stem != "" || ext != "", "filename parts must not both be empty")
	return filepath.Join(dir, fmt.Sprintf("%s-%d%s", stem, maxUploadCollisions+1, ext))
}

// composeAgentMessage adds an uploaded file list with full paths to the prompt.
func composeAgentMessage(msg string, atts []chatAttachment, baseDir string) string {
	if len(atts) == 0 {
		return msg
	}
	var b strings.Builder
	b.WriteString(msg)
	b.WriteString("\n\n[User-uploaded attachments] (absolute paths; view with Read/Bash when needed):")
	for _, a := range atts {
		fmt.Fprintf(&b, "\n- %s (%s)", filepath.Join(baseDir, a.Path), humanBytes(a.Size))
	}
	assert.That(b.Len() > len(msg), "the message must grow by the attachment list")
	return b.String()
}

// userActivityWithAttachments builds the saved user activity row.
func userActivityWithAttachments(worker, text string, atts []chatAttachment) db.Activity {
	assert.That(worker != "", "worker must not be empty")
	a := db.Activity{Worker: worker, Kind: "user", Summary: text}
	if len(atts) > 0 {
		blob, err := json.Marshal(map[string]any{"text": text, "attachments": atts})
		if err != nil {
			log.Printf("[upload] marshal attachment activity: %v", err)
		} else {
			a.Detail = string(blob)
		}
	}
	assert.That(a.Kind == "user", "activity kind must be user")
	return a
}

func humanBytes(n int64) string {
	switch {
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.1f KB", float64(n)/(1<<10))
	default:
		return fmt.Sprintf("%d B", n)
	}
}
