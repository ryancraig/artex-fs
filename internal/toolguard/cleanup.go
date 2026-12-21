package toolguard

import (
	"errors"
	"io/fs"
	"log"
	"os"
	"syscall"

	"github.com/infrashift/lantern/internal/assert"
)

// noteCleanup logs the error of a cleanup step that has no caller to return
// it to. It ignores the expected results of a cleanup: the process has ended,
// the file does not exist, or an earlier step closed the file.
func noteCleanup(step string, err error) {
	assert.That(step != "", "a cleanup step has a name")
	if err == nil || errors.Is(err, os.ErrProcessDone) || errors.Is(err, syscall.ESRCH) ||
		errors.Is(err, fs.ErrNotExist) || errors.Is(err, os.ErrClosed) {
		return
	}
	log.Printf("[toolguard] %s: %v", step, err)
}
