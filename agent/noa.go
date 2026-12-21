package agent

import (
	"log"
	"path/filepath"

	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/noaadapter"

	"github.com/infrashift/lantern/internal/assert"
)

// enableNoa turns on model-driven context compact mode when enabled reports true.
// Failures log a warning and fall back to built-in compaction.
func enableNoa(opts *agentcore.Options, enabled BoolResolver, archiveRoot, sessionID string) {
	assert.That(opts != nil, "agentcore options must not be nil")
	if enabled == nil || !enabled.Enabled() {
		return
	}
	warn := func(msg string) { log.Printf("[noa] %s: %s", sessionID, msg) }
	if opts.OnWarn == nil {
		opts.OnWarn = warn
	}
	if err := noaadapter.Enable(opts, noaadapter.Options{
		ArchiveBaseDir: filepath.Join(archiveRoot, "noa"),
		SessionID:      sessionID,
		OnWarn:         warn,
	}); err != nil {
		warn("failed to enable noa compression, falling back to built-in compaction: " + err.Error())
		return
	}
	// Clear Compaction because agentcore warns when both context managers exist.
	opts.Compaction = nil
	assert.That(opts.Compaction == nil, "noa must clear built-in compaction")
}
