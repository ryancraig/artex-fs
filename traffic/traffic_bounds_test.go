package traffic

import (
	"crypto/sha256"
	"encoding/hex"
	"math"
	"os"
	"path/filepath"
	"testing"
)

func TestBlobRangeHandlesMaxInt64WithoutOverflow(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	tr := &Traffic{dir: dir}
	payload := []byte("hello-lantern-blob")
	sum := sha256.Sum256(payload)
	hash := hex.EncodeToString(sum[:])

	blobDir := filepath.Join(dir, "_blobs", "sha256", hash[:2])
	if err := os.MkdirAll(blobDir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(blobDir, hash+".bin"), payload, 0o600); err != nil {
		t.Fatal(err)
	}

	got, total, err := tr.BlobRange(hash, 6, math.MaxInt64)
	if err != nil {
		t.Fatalf("BlobRange failed: %v", err)
	}
	if total != int64(len(payload)) || string(got) != "lantern-blob" {
		t.Fatalf("got %q (total=%d), want %q (total=%d)", string(got), total, "lantern-blob", len(payload))
	}
}
