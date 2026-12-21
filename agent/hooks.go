package agent

import (
	"context"

	actool "github.com/Autumn-27/norma/tool"

	"github.com/infrashift/lantern/db"
	"github.com/infrashift/lantern/internal/assert"
)

// RuntimeHooks gives server-backed prompts, wrap-up settings, policies,
// tool hooks, and intel callbacks without package globals.
type RuntimeHooks interface {
	PromptOverride(agentKey string) (string, bool)
	OpsecEnabled() bool
	WrapupOverride(agentKey string) (string, bool)
	WrapupMaxTurnsOverride(agentKey string) (int, bool)
	WrapupTaskTimeoutOverride(agentKey string) (string, bool)
	WrapupTaskTimeoutTurnsOverride(agentKey string) (int, bool)
	FindingTrafficBindingEnabled() bool
	IntelligenceEnabled() bool
	IntelligenceRecord(ctx context.Context, taskID, nodeID int64, worker string, input db.IntelligenceInput) (int64, error)
	OnCredentialRecorded()
	AugmentTools(ctx context.Context, agentKey string) ([]actool.CoreTool, DeferredInfo, ToolCleanup)
	ResolveTools(ctx context.Context, agentKey string, tools []actool.CoreTool) []actool.CoreTool
}

// BaseRuntimeHooks provides no-op defaults for RuntimeHooks.
// Embed BaseRuntimeHooks to override only selected methods.
type BaseRuntimeHooks struct{}

// PromptOverride reports no stored prompt override.
func (BaseRuntimeHooks) PromptOverride(string) (string, bool) { return "", false }

// OpsecEnabled reports false by default.
func (BaseRuntimeHooks) OpsecEnabled() bool { return false }

// WrapupOverride reports no stored wrap-up prompt override.
func (BaseRuntimeHooks) WrapupOverride(string) (string, bool) { return "", false }

// WrapupMaxTurnsOverride reports no stored wrap-up turn override.
func (BaseRuntimeHooks) WrapupMaxTurnsOverride(string) (int, bool) { return 0, false }

// WrapupTaskTimeoutOverride reports no stored task-timeout wrap-up override.
func (BaseRuntimeHooks) WrapupTaskTimeoutOverride(string) (string, bool) { return "", false }

// WrapupTaskTimeoutTurnsOverride reports no stored task-timeout turn override.
func (BaseRuntimeHooks) WrapupTaskTimeoutTurnsOverride(string) (int, bool) { return 0, false }

// FindingTrafficBindingEnabled reports false by default.
func (BaseRuntimeHooks) FindingTrafficBindingEnabled() bool { return false }

// IntelligenceEnabled reports false by default.
func (BaseRuntimeHooks) IntelligenceEnabled() bool { return false }

// IntelligenceRecord reports no recorded intel item.
func (BaseRuntimeHooks) IntelligenceRecord(ctx context.Context, _, _ int64, _ string, _ db.IntelligenceInput) (int64, error) {
	assert.That(ctx != nil, "context must not be nil")
	return 0, nil
}

// OnCredentialRecorded performs no action by default.
func (BaseRuntimeHooks) OnCredentialRecorded() {}

// AugmentTools returns no extra tools and a no-op cleanup.
func (BaseRuntimeHooks) AugmentTools(ctx context.Context, _ string) ([]actool.CoreTool, DeferredInfo, ToolCleanup) {
	assert.That(ctx != nil, "context must not be nil")
	return nil, DeferredInfo{}, NoopCleanup{}
}

// ResolveTools returns the input tool slice unchanged.
func (BaseRuntimeHooks) ResolveTools(ctx context.Context, _ string, tools []actool.CoreTool) []actool.CoreTool {
	assert.That(ctx != nil, "context must not be nil")
	return tools
}

type runtimeHooksKey struct{}

// WithRuntimeHooks attaches hooks to ctx for downstream agent operations.
func WithRuntimeHooks(ctx context.Context, hooks RuntimeHooks) context.Context {
	assert.That(ctx != nil, "parent context must not be nil")
	if hooks == nil {
		hooks = BaseRuntimeHooks{}
	}
	out := context.WithValue(ctx, runtimeHooksKey{}, hooks)
	assert.That(out != nil, "derived context must not be nil")
	return out
}

// RuntimeHooksFrom returns the RuntimeHooks stored on ctx, or BaseRuntimeHooks.
func RuntimeHooksFrom(ctx context.Context) RuntimeHooks {
	if ctx != nil {
		if hooks, ok := ctx.Value(runtimeHooksKey{}).(RuntimeHooks); ok && hooks != nil {
			assert.That(hooks != nil, "resolved runtime hooks must not be nil")
			return hooks
		}
	}
	return BaseRuntimeHooks{}
}
