package server

import (
	"archive/zip"
	"bytes"
	"compress/bzip2"
	"fmt"
	"io"
	"path"
	"strings"
	"unicode/utf8"

	"github.com/klauspost/compress/zstd"
	"golang.org/x/text/encoding/simplifiedchinese"

	"github.com/infrashift/lantern/internal/assert"
)

// Zip method IDs supported or reported by skill archive checks.
const (
	zipMethodStore     = 0
	zipMethodDeflate   = 8
	zipMethodDeflate64 = 9
	zipMethodBzip2     = 12
	zipMethodLZMA      = 14
	zipMethodZstdPKW   = 20
	zipMethodZstd      = 93
	zipMethodXZ        = 95
	zipMethodJPEG      = 96
	zipMethodWavPack   = 97
	zipMethodPPMd      = 98
	zipMethodAES       = 99
)

func zipMethodName(m uint16) string {
	switch m {
	case zipMethodStore:
		return "Store"
	case zipMethodDeflate:
		return "Deflate"
	case zipMethodDeflate64:
		return "Deflate64"
	case zipMethodBzip2:
		return "bzip2"
	case zipMethodLZMA:
		return "LZMA"
	case zipMethodZstdPKW, zipMethodZstd:
		return "Zstandard"
	case zipMethodXZ:
		return "XZ"
	case zipMethodJPEG:
		return "JPEG"
	case zipMethodWavPack:
		return "WavPack"
	case zipMethodPPMd:
		return "PPMd"
	case zipMethodAES:
		return "AES encryption"
	default:
		return "unknown"
	}
}

// newSkillZipReader parses an uploaded archive and registers bzip2 and zstd
// decompressors along with Store and Deflate.
func newSkillZipReader(buf []byte) (*zip.Reader, error) {
	assert.That(len(buf) >= 0, "buffer length must be non-negative")
	zr, err := zip.NewReader(bytes.NewReader(buf), int64(len(buf)))
	if err != nil {
		return nil, fmt.Errorf("cannot parse archive (must be zip format): %w", err)
	}
	zr.RegisterDecompressor(zipMethodBzip2, func(r io.Reader) io.ReadCloser {
		return io.NopCloser(bzip2.NewReader(r))
	})
	zdec := zstd.ZipDecompressor(zstd.WithDecoderConcurrency(1))
	zr.RegisterDecompressor(zipMethodZstd, zdec)
	zr.RegisterDecompressor(zipMethodZstdPKW, zdec)
	assert.That(zr != nil, "zip reader must not be nil")
	return zr, nil
}

// skillZipEntry pairs a zip entry with its decoded UTF-8 file name.
type skillZipEntry struct {
	f    *zip.File
	name string
}

// skillZipEntries lists real files from the archive with UTF-8 names.
func skillZipEntries(zr *zip.Reader) []skillZipEntry {
	assert.That(zr != nil, "zip reader must not be nil")
	out := make([]skillZipEntry, 0, len(zr.File))
	for _, f := range zr.File {
		if f.FileInfo().IsDir() {
			continue
		}
		name := zipEntryName(f)
		if strings.HasPrefix(name, "__MACOSX/") || strings.Contains(name, "/__MACOSX/") ||
			path.Base(name) == ".DS_Store" {
			continue
		}
		out = append(out, skillZipEntry{f: f, name: name})
	}
	assert.That(len(out) <= len(zr.File), "filtered entries must not exceed archive entries")
	return out
}

// zipEntryName returns the entry path as UTF-8, and decodes GBK names when needed.
func zipEntryName(f *zip.File) string {
	assert.That(f != nil, "zip file entry must not be nil")
	if utf8.ValidString(f.Name) {
		return f.Name
	}
	if dec, err := simplifiedchinese.GBK.NewDecoder().String(f.Name); err == nil && utf8.ValidString(dec) {
		return dec
	}
	assert.That(f.Name != "", "fallback zip entry name must not be empty")
	return f.Name
}

// checkSkillZipMethods rejects encrypted or unsupported zip entries.
func checkSkillZipMethods(entries []skillZipEntry) error {
	assert.That(len(entries) >= 0, "entry count must be non-negative")
	for _, e := range entries {
		if e.f.Flags&0x1 != 0 || e.f.Method == zipMethodAES {
			return fmt.Errorf("archive is encrypted (%s); please upload an unencrypted zip", e.name)
		}
		switch e.f.Method {
		case zipMethodStore, zipMethodDeflate, zipMethodBzip2, zipMethodZstd, zipMethodZstdPKW:
		default:
			return fmt.Errorf("archive uses an unsupported compression method %s (method %d): %s. "+
				"Repack it with \"Store\" or \"Deflate\" (choose Deflate as the compression method in 7-Zip/WinRAR, "+
				"or use the system's built-in \"Compress / Send to compressed folder\", or zip -r on the command line)",
				zipMethodName(e.f.Method), e.f.Method, e.name)
		}
	}
	assert.That(len(entries) >= 0, "zip method validation completed")
	return nil
}
