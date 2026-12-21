package intercept

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/infrashift/lantern/internal/assert"
	"github.com/infrashift/lantern/internal/modelanswer"
)

const (
	// MaxJudgeRetryCount is the upper bound on fallback judge retries.
	MaxJudgeRetryCount = 20
	// MaxJudgeRetryIntervalMS is the upper bound on the judge retry wait in milliseconds.
	MaxJudgeRetryIntervalMS     = 3600_000
	defaultJudgeRetryIntervalMS = 1000
)

// ValidateRetry checks retry count and retry interval bounds before save.
func (c JudgeConfig) ValidateRetry() error {
	if c.RetryCount < 0 || c.RetryCount > MaxJudgeRetryCount {
		return fmt.Errorf("retry_count must be between 0 and %d", MaxJudgeRetryCount)
	}
	if c.RetryIntervalMS < 0 || c.RetryIntervalMS > MaxJudgeRetryIntervalMS {
		return fmt.Errorf("retry_interval_ms must be between 0 and %d", MaxJudgeRetryIntervalMS)
	}
	assert.That(c.RetryCount >= 0 && c.RetryCount <= MaxJudgeRetryCount, "validated retry count must be in range")
	assert.That(c.RetryIntervalMS >= 0 && c.RetryIntervalMS <= MaxJudgeRetryIntervalMS, "validated retry interval must be in range")
	return nil
}

func waitRetryInterval(ctx context.Context, intervalMS int) error {
	assert.That(ctx != nil, "context must not be nil")
	if intervalMS <= 0 {
		return ctx.Err()
	}
	timer := time.NewTimer(time.Duration(intervalMS) * time.Millisecond)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		assert.That(intervalMS > 0, "timer wait requires positive interval")
		return nil
	}
}

func runSingleReview(ctx context.Context, cfg JudgeConfig, rv Reviewer, input ReviewInput) (Decision, error) {
	assert.That(ctx != nil && rv != nil, "context and reviewer must not be nil")
	callCtx := ctx
	var cancel context.CancelFunc
	if cfg.TimeoutSeconds > 0 {
		callCtx, cancel = context.WithTimeout(ctx, time.Duration(cfg.TimeoutSeconds)*time.Second)
		defer cancel()
	}
	out, err := rv.Review(callCtx, cfg.ProfileID, cfg.Prompt, input)
	if callCtx.Err() != nil {
		err = callCtx.Err()
	}
	if err == nil && out.Action != "allow" && out.Action != "ask" && out.Action != "deny" {
		err = fmt.Errorf("model output could not be parsed")
	}
	assert.That(err != nil || out.Action == "allow" || out.Action == "ask" || out.Action == "deny", "valid review result must have known action")
	return out, err
}

func reviewWithRetry(ctx context.Context, cfg JudgeConfig, rv Reviewer, input ReviewInput) (out Decision, err error) {
	assert.That(ctx != nil && rv != nil, "context and reviewer must not be nil")
	maxTries := max(cfg.RetryCount, 0) + 1
	for try := 0; try < maxTries; try++ {
		if ctx.Err() != nil {
			return out, ctx.Err()
		}
		if try > 0 {
			if waitErr := waitRetryInterval(ctx, cfg.RetryIntervalMS); waitErr != nil {
				return out, waitErr
			}
		}
		out, err = runSingleReview(ctx, cfg, rv, input)
		if err == nil {
			assert.That(out.Action == "allow" || out.Action == "ask" || out.Action == "deny", "successful retry must return valid action")
			return out, nil
		}
		if errors.Is(err, modelanswer.ErrInvalid) {
			// The reviewer already asked for corrections with the exact error.
			return out, err
		}
	}
	assert.That(err != nil, "exhausted retry loop must return an error")
	return out, err
}
