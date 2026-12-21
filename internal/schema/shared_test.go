package schema

import (
	"sync"
	"testing"
)

func TestSharedReturnsOneValidator(t *testing.T) {
	first, err := Shared()
	if err != nil {
		t.Fatal(err)
	}
	second, err := Shared()
	if err != nil || first != second {
		t.Fatalf("second validator differs: %v", err)
	}
}

func TestValidatorReplacesItsContext(t *testing.T) {
	v, err := New()
	if err != nil {
		t.Fatal(err)
	}
	v.checks = maxContextChecks - 4
	before := v.ctx
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			if verr := v.Verify("#TaskControlRequest", []byte(`{"action":"pause"}`), nil); verr != nil {
				t.Errorf("valid request: %v", verr)
			}
			if v.Verify("#TaskControlRequest", []byte(`{"action":"stop"}`), nil) == nil {
				t.Error("invalid request accepted")
			}
			if !v.HasDefinition("#TaskControlRequest") {
				t.Error("definition is missing")
			}
		})
	}
	wg.Wait()
	if v.ctx == before || v.checks > 16 {
		t.Fatalf("the context did not change, checks=%d", v.checks)
	}
}
