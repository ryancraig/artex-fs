package server

import (
	"archive/zip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/infrashift/lantern/db"
	"github.com/infrashift/lantern/evidence"
	"github.com/infrashift/lantern/internal/assert"
	"github.com/infrashift/lantern/report"
)

type exportedScreenshot struct {
	ReportPath  string `json:"report_path"`
	ArchivePath string `json:"archive_path"`
	SourcePath  string `json:"-"`
	CapturedAt  string `json:"captured_at"`
}

var screenshotMarkdownLink = regexp.MustCompile(`!\[([^\]]*)\]\(([^)\s]+)\)`) // semscope: allow(NASA-P10-06) compiled regexp constant

func writeFindingsEvidenceZip(out io.Writer, findings []*db.Finding, stage string, now time.Time, workspaceDir string) error {
	assert.That(out != nil, "zip output must not be nil")
	zw := zip.NewWriter(out)
	if err := writeFindingsZipEntries(zw, findings, stage, now, workspaceDir); err != nil {
		return errors.Join(err, zw.Close())
	}
	return zw.Close()
}

func writeFindingsZipEntries(zw *zip.Writer, findings []*db.Finding, stage string, now time.Time, workspaceDir string) error {
	assert.That(zw != nil, "zip writer must not be nil")
	store := evidence.New(nil, nil, stage) // private export copy; not subject to GC
	used := map[string]int{}
	evidencePaths := map[string]bool{}
	for _, f := range findings {
		if err := writeFindingReportEntries(zw, f, exportReportName(used, f), now, workspaceDir); err != nil {
			return err
		}
		for _, b := range f.TrafficBindings {
			prefix := fmt.Sprintf("evidence/%d/%d/", f.ID, b.ID)
			if evidencePaths[prefix] {
				continue
			}
			evidencePaths[prefix] = true
			if err := writeTrafficBindingEntries(zw, store, prefix, b); err != nil {
				return err
			}
		}
	}
	assert.That(len(evidencePaths) <= countTrafficBindings(findings), "evidence folders must not exceed traffic bindings")
	return nil
}

// countTrafficBindings returns the number of traffic bindings of all findings.
func countTrafficBindings(findings []*db.Finding) int {
	n := 0
	for _, f := range findings {
		n += len(f.TrafficBindings)
	}
	return n
}

// exportReportName returns a unique archive name for the report of f.
// used counts the names that the archive already has.
func exportReportName(used map[string]int, f *db.Finding) string {
	assert.That(used != nil && f != nil, "name counts and finding must not be nil")
	base := report.FindingFilename(f)
	name := base
	if n := used[base]; n > 0 {
		name = fmt.Sprintf("%s-%d.md", strings.TrimSuffix(base, ".md"), n+1)
	}
	assert.That(name != "", "report name must not be empty")
	used[base]++
	return name
}

// writeFindingReportEntries writes the report of f, its screenshots, and the screenshot manifest.
func writeFindingReportEntries(zw *zip.Writer, f *db.Finding, name string, now time.Time, workspaceDir string) error {
	assert.That(zw != nil && f != nil && name != "", "zip writer, finding, and name must be valid")
	reportText, screenshots, err := prepareFindingExportReport(report.SingleFindingMarkdown(f, now), f.ID, workspaceDir)
	if err != nil {
		return err
	}
	w, err := zw.Create(name)
	if err != nil {
		return err
	}
	if _, err = io.WriteString(w, reportText); err != nil {
		return err
	}
	for _, screenshot := range screenshots {
		if copyErr := copyZipFile(zw, screenshot.ArchivePath, screenshot.SourcePath); copyErr != nil {
			return copyErr
		}
	}
	if len(screenshots) == 0 {
		return nil
	}
	assert.That(len(screenshots) > 0, "a screenshot manifest needs screenshots")
	manifestPath := fmt.Sprintf("screenshots/%d/manifest.json", f.ID)
	mw, err := zw.Create(manifestPath)
	if err != nil {
		return err
	}
	return json.NewEncoder(mw).Encode(map[string]any{"finding_id": f.ID, "screenshots": screenshots})
}

// writeTrafficBindingEntries writes the manifest of one traffic binding and the request and response.
func writeTrafficBindingEntries(zw *zip.Writer, store *evidence.Store, prefix string, b db.FindingTrafficBinding) error {
	assert.That(zw != nil && store != nil && prefix != "", "zip writer, store, and prefix must be valid")
	w, err := zw.Create(prefix + "manifest.json")
	if err != nil {
		return err
	}
	if err := json.NewEncoder(w).Encode(b); err != nil {
		return err
	}
	for _, side := range []string{"request", "response"} {
		if err := writeTrafficSideEntries(zw, store, prefix, b, side); err != nil {
			return err
		}
	}
	return nil
}

// writeTrafficSideEntries writes one side of a traffic snapshot two times:
// as an HTTP message with its head, and as the raw body.
func writeTrafficSideEntries(zw *zip.Writer, store *evidence.Store, prefix string, b db.FindingTrafficBinding, side string) (err error) {
	assert.That(side == "request" || side == "response", "traffic side must be request or response")
	body, _, err := store.OpenBody(b.Snapshot, side)
	if err != nil {
		return err
	}
	assert.That(body != nil, "evidence body must not be nil")
	defer func() {
		err = errors.Join(err, body.Close())
	}()
	w, err := zw.Create(prefix + side + ".http")
	if err != nil {
		return err
	}
	head := b.Snapshot.ReqHead
	if side == "response" {
		head = b.Snapshot.RespHead
	}
	if _, err = io.WriteString(w, strings.TrimRight(head, "\r\n")+"\n\n"); err != nil {
		return err
	}
	if _, err = io.Copy(w, body); err != nil {
		return err
	}
	if _, err = body.Seek(0, io.SeekStart); err != nil {
		return err
	}
	w, err = zw.Create(prefix + side + ".bin")
	if err != nil {
		return err
	}
	_, err = io.Copy(w, body)
	return err
}

func buildFindingsEvidenceZip(path string, findings []*db.Finding, stage string, now time.Time, workspaceDir string) error {
	assert.That(path != "", "zip path must not be empty")
	f, err := os.OpenFile(filepath.Clean(path), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	writeErr := writeFindingsEvidenceZip(f, findings, stage, now, workspaceDir)
	syncErr := f.Sync()
	closeErr := f.Close()
	if joined := errors.Join(writeErr, syncErr, closeErr); joined != nil {
		return joined
	}
	// Read each compressed entry again to check the finished ZIP and its CRCs,
	// before the caller starts an HTTP download response.
	return checkFindingsEvidenceZip(path)
}

// checkFindingsEvidenceZip reads each entry of the ZIP at path to the end, so the reader checks each CRC.
func checkFindingsEvidenceZip(path string) (err error) {
	assert.That(path != "", "zip path must not be empty")
	archive, err := zip.OpenReader(path)
	if err != nil {
		return err
	}
	assert.That(archive != nil, "zip archive must not be nil")
	defer func() {
		err = errors.Join(err, archive.Close())
	}()
	for _, entry := range archive.File {
		if err := readZipEntryToEnd(entry); err != nil {
			return err
		}
	}
	return nil
}

// readZipEntryToEnd reads entry to its end. The zip reader checks the CRC at the end and
// gives an error when the entry has more data than its header tells.
func readZipEntryToEnd(entry *zip.File) error {
	assert.That(entry != nil, "zip entry must not be nil")
	if entry.UncompressedSize64 >= math.MaxInt64 {
		return fmt.Errorf("zip entry %s is too large", entry.Name)
	}
	r, err := entry.Open()
	if err != nil {
		return err
	}
	assert.That(r != nil, "zip entry reader must not be nil")
	// One byte more than the header size lets the reader get to the end and check the CRC.
	_, readErr := io.CopyN(io.Discard, r, int64(entry.UncompressedSize64)+1)
	if errors.Is(readErr, io.EOF) {
		readErr = nil
	}
	return errors.Join(readErr, r.Close())
}

func copyZipFile(zw *zip.Writer, archivePath, sourcePath string) (err error) {
	assert.That(zw != nil && archivePath != "", "zip writer and archive path must be valid")
	in, err := os.Open(filepath.Clean(sourcePath))
	if err != nil {
		return err
	}
	assert.That(in != nil, "source file must not be nil")
	defer func() {
		err = errors.Join(err, in.Close())
	}()
	out, err := zw.Create(archivePath)
	if err != nil {
		return err
	}
	_, err = io.Copy(out, in)
	return err
}

func prepareFindingExportReport(markdown string, findingID int64, workspaceDir string) (text string, screenshots []exportedScreenshot, err error) {
	var out strings.Builder
	seen := map[string]bool{}
	last := 0
	for _, match := range screenshotMarkdownLink.FindAllStringSubmatchIndex(markdown, -1) {
		out.WriteString(markdown[last:match[0]])
		raw := markdown[match[4]:match[5]]
		source, ok := resolveExportScreenshot(workspaceDir, raw)
		if !ok {
			out.WriteString(markdown[match[0]:match[1]])
			last = match[1]
			continue
		}
		archivePath := filepath.ToSlash(fmt.Sprintf("screenshots/%d/%s", findingID, filepath.Base(source)))
		if !seen[archivePath] {
			info, statErr := statExportScreenshot(workspaceDir, source)
			if statErr != nil {
				return "", nil, statErr
			}
			screenshots = append(screenshots, exportedScreenshot{ReportPath: raw, ArchivePath: archivePath, SourcePath: source, CapturedAt: info.ModTime().Format("2006-01-02 15:04:05")})
			seen[archivePath] = true
		}
		// Keep the original alt text and replace only the image URL.
		out.WriteString(markdown[match[0]:match[4]])
		out.WriteString(archivePath)
		out.WriteString(markdown[match[5]:match[1]])
		last = match[1]
	}
	out.WriteString(markdown[last:])
	assert.That(len(screenshots) == len(seen), "each copied screenshot must have one archive path")
	return out.String(), screenshots, nil
}

// isExportScreenshotExt tells if ext is one of the only file types that an export copies
// out of the data directory. The path comes from report Markdown, which agents write and
// target content can steer. So the export never trusts it to name an arbitrary file.
func isExportScreenshotExt(ext string) bool {
	switch ext {
	case ".png", ".jpg", ".jpeg", ".gif", ".webp":
		return true
	default:
		return false
	}
}

// exportScreenshotPath is where screenshots live, relative to the data directory.
var exportScreenshotPath = regexp.MustCompile(`^(?:tasks|sessions)/[^/]+/findings/screenshots/.+$`) // semscope: allow(NASA-P10-06) compiled regexp constant

func resolveExportScreenshot(workspaceDir, raw string) (path string, ok bool) {
	assert.That(workspaceDir != "", "data directory must not be empty")
	value := strings.TrimSpace(raw)
	value = strings.TrimPrefix(value, "workspace://")
	value = strings.TrimPrefix(value, "file://")
	if value == "" {
		return "", false
	}
	if filepath.IsAbs(value) {
		return containedExportScreenshot(workspaceDir, filepath.Clean(value))
	}
	rel := filepath.Clean(strings.TrimPrefix(value, "/"))
	prefix := filepath.Join("findings", "screenshots") + string(os.PathSeparator)
	if rel == "." || !strings.HasPrefix(rel, prefix) || strings.Contains(rel, ".."+string(os.PathSeparator)) {
		return "", false
	}
	// The code below puts the name into a glob pattern. Refuse pattern characters,
	// so the name can only match itself.
	if strings.ContainsAny(filepath.ToSlash(rel), "*?[\\") {
		return "", false
	}
	matches, err := filepath.Glob(filepath.Join(filepath.Clean(workspaceDir), "sessions", "*", rel))
	if err != nil || len(matches) == 0 {
		return "", false
	}
	var newest string
	var newestTime int64
	for _, match := range matches {
		candidate, contained := containedExportScreenshot(workspaceDir, match)
		if !contained {
			continue
		}
		info, statErr := statExportScreenshot(workspaceDir, candidate)
		if statErr != nil {
			continue
		}
		if newest == "" || info.ModTime().UnixNano() > newestTime {
			newest, newestTime = candidate, info.ModTime().UnixNano()
		}
	}
	return newest, newest != ""
}

// containedExportScreenshot accepts a path only when, with symbolic links
// resolved, it is a regular image file inside a findings/screenshots directory of
// the data directory. It returns the resolved path.
func containedExportScreenshot(workspaceDir, candidate string) (resolvedPath string, ok bool) {
	assert.That(workspaceDir != "" && candidate != "", "data directory and candidate must not be empty")
	if !isExportScreenshotExt(strings.ToLower(filepath.Ext(candidate))) {
		return "", false
	}
	base, err := filepath.EvalSymlinks(filepath.Clean(workspaceDir))
	if err != nil {
		return "", false
	}
	resolved, err := filepath.EvalSymlinks(candidate)
	if err != nil {
		return "", false
	}
	rel, err := filepath.Rel(base, resolved)
	if err != nil || !filepath.IsLocal(rel) || !exportScreenshotPath.MatchString(filepath.ToSlash(rel)) {
		return "", false
	}
	if !isExportScreenshotExt(strings.ToLower(filepath.Ext(resolved))) {
		return "", false
	}
	info, err := statExportScreenshot(workspaceDir, resolved)
	if err != nil || !info.Mode().IsRegular() {
		return "", false
	}
	assert.That(filepath.IsAbs(resolved) || !filepath.IsAbs(base), "resolved path must be as absolute as the data directory")
	return resolved, true
}

// statExportScreenshot gets the file info of the resolved screenshot path.
// It uses an os.Root at the data directory, so the lookup cannot go out of that directory.
func statExportScreenshot(workspaceDir, resolved string) (info os.FileInfo, err error) {
	assert.That(workspaceDir != "" && resolved != "", "data directory and path must not be empty")
	base, err := filepath.EvalSymlinks(filepath.Clean(workspaceDir))
	if err != nil {
		return nil, err
	}
	rel, err := filepath.Rel(base, resolved)
	if err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(base)
	if err != nil {
		return nil, err
	}
	defer func() {
		err = errors.Join(err, root.Close())
	}()
	info, err = root.Stat(rel)
	if err != nil {
		return nil, err
	}
	assert.That(info != nil, "screenshot file info must not be nil")
	return info, nil
}
