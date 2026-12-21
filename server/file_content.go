package server

import (
	"bytes"
	"io"
	"net/http"
	"net/url"
	"unicode/utf8"

	"github.com/infrashift/lantern/internal/assert"
)

func setFileDisposition(w http.ResponseWriter, kind, name string) {
	assert.That(w != nil, "response writer must not be nil")
	assert.That(kind != "", "disposition kind must not be empty")
	w.Header().Set("Content-Disposition", kind+"; filename=\""+sanitizeFilename(name)+"\"; filename*=UTF-8''"+url.PathEscape(name))
}

// writeTextFile limits the read size because running agents can add data to a
// file between the stat call and the read call.
func writeTextFile(w http.ResponseWriter, path string, r io.Reader, size int64) {
	assert.That(w != nil && r != nil, "response writer and reader must not be nil")
	result := map[string]any{"path": path, "size": size, "binary": false}
	if size > maxWorkspaceRead {
		result["too_large"], result["binary"] = true, true
		writeJSON(w, 200, result)
		return
	}
	data, err := io.ReadAll(io.LimitReader(r, maxWorkspaceRead+1))
	if err != nil {
		writeErr(w, 500, "taskFiles.failed")
		return
	}
	result["size"] = len(data)
	switch {
	case len(data) > maxWorkspaceRead:
		result["too_large"], result["binary"] = true, true
	case bytes.IndexByte(data, 0) >= 0 || !utf8.Valid(data):
		result["binary"] = true
	default:
		result["content"] = string(data)
	}
	assert.That(result["size"] != nil, "result size must be set")
	writeJSON(w, 200, result)
}
