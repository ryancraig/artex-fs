package alerts

import (
	"github.com/infrashift/lantern/internal/assert"
)

// Snapshot is the JSONB schema of notification_events.snapshot.
// The db layer writes it inside the finding transaction so alerts keep event-time facts.
type Snapshot struct {
	// Event kind: finding_created or finding_status_changed.
	Kind      string  `json:"kind"`
	FindingID int64   `json:"finding_id"`
	TaskID    int64   `json:"task_id"`
	VulnClass string  `json:"vulnclass"`
	Name      string  `json:"name"`
	Severity  string  `json:"severity"`
	Summary   string  `json:"summary"`
	AssetIDs  []int64 `json:"asset_ids"`
	// Non-empty only when kind equals finding_status_changed.
	FromStatus string `json:"from_status,omitempty"`
	ToStatus   string `json:"to_status,omitempty"`
}

// Item holds one finding for a channel adapter to render.
type Item struct {
	FindingID int64
	Name      string
	VulnClass string
	Severity  string
	Summary   string
	// Assets holds resolved asset display names supplied by the server layer.
	Assets []string
	// DetailURL links to the finding detail page when public_base_url has a value.
	DetailURL string
	// FromStatus and ToStatus apply to status-change events only.
	FromStatus string
	ToStatus   string
}

// IsStatusChange reports whether the item represents a status-change event.
func (i Item) IsStatusChange() bool {
	changed := i.FromStatus != "" || i.ToStatus != ""
	assert.That(changed == (i.FromStatus != "" || i.ToStatus != ""), "status change check must match status fields")
	assert.That(!changed || i.FromStatus != "" || i.ToStatus != "", "status change requires at least one status")
	return changed
}

// Title returns the item display title.
// It prefers Name, falls back to VulnClass, and uses a placeholder when both are empty.
func (i Item) Title() string {
	var title string
	switch {
	case i.Name != "":
		title = i.Name
	case i.VulnClass != "":
		title = i.VulnClass
	default:
		title = "(unnamed finding)"
	}
	assert.That(title != "", "item title must never be empty")
	assert.That(i.Name == "" || title == i.Name, "non-empty Name must take precedence")
	return title
}

// Message holds the full payload for one channel send.
type Message struct {
	// Items holds one finding for a single alert or a slice for a digest.
	Items []Item
	// Batch selects digest format with time window and item count.
	Batch bool
	// WindowMinutes sets the digest period in minutes for deterministic tests.
	WindowMinutes int
	// HomeURL holds the platform console URL when public_base_url has a value.
	HomeURL string
}
