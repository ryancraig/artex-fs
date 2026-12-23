package server

import (
	"encoding/json"
	"log"
	"net/http"
	"time"

	"github.com/infrashift/lantern/internal/assert"
	"github.com/infrashift/lantern/internal/toolguard"
)

type metricValue struct {
	UsedBytes  uint64  `json:"used_bytes"`
	TotalBytes uint64  `json:"total_bytes"`
	Percent    float64 `json:"percent"`
}

type resourceLimitsInfo struct {
	ContainerMemoryLimitBytes uint64 `json:"container_memory_limit_bytes"`
	ContainerMemoryBounded    bool   `json:"container_memory_bounded"`
	ContainerPidsLimit        uint64 `json:"container_pids_limit"`
	ToolMemoryLimitMB         int    `json:"tool_memory_limit_mb"`
	ToolTimeoutSeconds        int    `json:"tool_timeout_seconds"`
	ToolPidsLimit             int    `json:"tool_pids_limit"`
	ToolCgroupAvailable       bool   `json:"tool_cgroup_available"`
	ToolRSSWatchdogAvailable  bool   `json:"tool_rss_watchdog_available"`
}

type systemMetricsResponse struct {
	Scope     string             `json:"scope"`
	Supported bool               `json:"supported"`
	Timestamp time.Time          `json:"timestamp"`
	CPU       metricValue        `json:"cpu"`
	Memory    metricValue        `json:"memory"`
	Disk      metricValue        `json:"disk"`
	DataDisk  metricValue        `json:"data_disk"`
	Container bool               `json:"container_metrics"`
	Limits    resourceLimitsInfo `json:"limits"`
}

func toolResourceLimits() resourceLimitsInfo {
	cfg := toolguard.FromEnv()
	info := resourceLimitsInfo{
		ToolMemoryLimitMB:        cfg.MemoryLimitMB,
		ToolTimeoutSeconds:       int(cfg.Timeout / time.Second),
		ToolPidsLimit:            cfg.PidsLimit,
		ToolCgroupAvailable:      toolguard.CgroupV2Available(),
		ToolRSSWatchdogAvailable: cfg.RSSWatchdogAvailable(),
	}
	assert.That(info.ToolMemoryLimitMB >= 0, "tool memory limit must be non-negative")
	assert.That(info.ToolTimeoutSeconds >= 0, "tool timeout must be non-negative")
	return info
}

func (s *Server) systemMetrics(w http.ResponseWriter, _ *http.Request) {
	assert.That(s != nil && w != nil, "server and response writer must not be nil")
	out := systemMetricsSnapshot(s)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	assert.That(out.Scope != "", "metrics scope must not be empty")
	if err := json.NewEncoder(w).Encode(out); err != nil {
		log.Printf("[metrics] encode response: %v", err)
	}
}
