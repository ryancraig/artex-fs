package server

import (
	"archive/zip"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/Autumn-27/norma/skill"

	"github.com/infrashift/lantern/db"
	"github.com/infrashift/lantern/internal/assert"
)

// validSkillName checks the agentskills.io name rules. The rules are wider, so a skill name
// can also be in Chinese (or another script). ASCII must stay lowercase
// alphanumeric and hyphens; the function accepts non-ASCII letters and digits as they are.
// 1-64 runes, the first rune is a letter, no hyphen at the start or end and no two hyphens together.
// The name is also a directory name under skillDir. So the function refuses all that can carry a
// path (separators, dots, spaces, control characters).
func validSkillName(name string) bool {
	if name == "" || !utf8.ValidString(name) {
		return false
	}
	rs := []rune(name)
	if len(rs) > 64 {
		return false
	}
	isLetter := func(r rune) bool {
		return (r >= 'a' && r <= 'z') || (r > unicode.MaxASCII && unicode.IsLetter(r))
	}
	if !isLetter(rs[0]) || rs[len(rs)-1] == '-' {
		return false
	}
	for _, r := range rs {
		switch {
		case isLetter(r), r >= '0' && r <= '9', r == '-':
		case r > unicode.MaxASCII && unicode.IsDigit(r):
		default:
			return false
		}
	}
	return !strings.Contains(name, "--")
}

type skillFileNode struct {
	Name          string   `json:"name"`
	Description   string   `json:"description,omitempty"`
	License       string   `json:"license,omitempty"`
	Compatibility string   `json:"compatibility,omitempty"`
	MCPs          []string `json:"mcps,omitempty"`
	Files         []string `json:"files"`
	// Usage ledger (db/skill_usage.go). Calls is 0 and LastUsed nil for a skill that no agent
	// called. The ledger has rows only for the skills that agents loaded.
	Calls    int        `json:"calls"`
	Tasks    int        `json:"tasks"`
	Agents   []string   `json:"usage_agents"`
	LastUsed *time.Time `json:"last_used,omitempty"`
}

func (s *Server) fsListSkills(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	if err := os.MkdirAll(s.skillDir, skillSubdirMode); err != nil {
		log.Printf("[skills] failed to make the skill directory: %v", err)
	}
	metaByDir := skillMetaByDir(s.skillDir)
	entries, err := os.ReadDir(s.skillDir)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	statBySkill := s.skillStatsByName()
	nodes := []skillFileNode{}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		dirName := e.Name()
		node := skillFileNode{Name: dirName, Agents: []string{}}
		if st, ok := statBySkill[dirName]; ok {
			node.Calls, node.Tasks, node.Agents, node.LastUsed = st.Calls, st.Tasks, st.Agents, st.LastUsed
		}
		if meta, ok := metaByDir[dirName]; ok {
			node.Description = meta.Description
			node.License = meta.License
			node.Compatibility = meta.Compatibility
			node.MCPs = meta.MCPs
		}
		node.Files, err = walkSkillFiles(filepath.Join(s.skillDir, dirName))
		if err != nil {
			log.Printf("[skills] failed to list the files of %s: %v", dirName, err)
		}
		if node.Files == nil {
			node.Files = []string{}
		}
		nodes = append(nodes, node)
	}
	writeJSON(w, 200, map[string]any{"skills": nodes})
}

// skillMetaByDir loads the skills under skillDir and maps each directory name to its skill metadata.
func skillMetaByDir(skillDir string) map[string]skill.Skill {
	metaByDir := map[string]skill.Skill{}
	allReg, err := skill.LoadDir(skillDir)
	if err != nil {
		log.Printf("[skills] failed to load the skills: %v", err)
	}
	if allReg == nil {
		return metaByDir
	}
	for _, sk := range allReg.List() {
		if sk.Dir != "" {
			metaByDir[filepath.Base(sk.Dir)] = sk
		}
	}
	return metaByDir
}

// skillStatsByName returns the usage stats of each skill. The usage is extra data only:
// when the read of the ledger fails, the counts stay at zero and the skill list does not fail.
func (s *Server) skillStatsByName() map[string]db.SkillStat {
	statBySkill := map[string]db.SkillStat{}
	if s.m.pg == nil {
		return statBySkill
	}
	stats, err := s.m.pg.SkillStats()
	if err != nil {
		log.Printf("[skills] failed to read usage stats: %v", err)
	}
	for _, st := range stats {
		statBySkill[st.Skill] = st
	}
	return statBySkill
}

// queryLimit returns the "limit" query value. An absent or non-numeric value gives 0,
// and the database then uses its default limit.
func queryLimit(r *http.Request) int {
	limit, err := strconv.Atoi(r.URL.Query().Get("limit"))
	if err != nil {
		return 0
	}
	return limit
}

// fsSkillUsage returns the recent calls of one skill, newest first (detail panel).
func (s *Server) fsSkillUsage(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	pg := s.pg(w)
	if pg == nil {
		return
	}
	name := r.PathValue("name")
	if !validSkillName(name) {
		writeErr(w, 400, "invalid skill name")
		return
	}
	calls, err := pg.RecentSkillCalls(name, queryLimit(r))
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"calls": calls})
}

// fsMissingSkills lists the skill names that agents asked for but that are not there.
// This gap list shows which procedures to write next.
func (s *Server) fsMissingSkills(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	pg := s.pg(w)
	if pg == nil {
		return
	}
	missing, err := pg.MissingSkillStats(queryLimit(r))
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"missing": missing})
}

// cleanStrs trims each string and drops empties.
func cleanStrs(in []string) []string {
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, s)
		}
	}
	return out
}

// createSkillRequest is the body of a create-skill request.
type createSkillRequest struct {
	Name          string   `json:"name"`
	Description   string   `json:"description"`   // required per agentskills.io spec
	License       string   `json:"license"`       // optional
	Compatibility string   `json:"compatibility"` // optional
	MCPs          []string `json:"mcps"`          // optional; MCP servers this skill unlocks
	Instructions  string   `json:"instructions"`  // optional; the server writes a short template if empty
}

func (s *Server) fsCreateSkill(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	var body createSkillRequest
	if err := decodeBody(w, r, maxFileBodyBytes, "#CreateSkillRequest", &body); err != nil {
		writeErr(w, bodyErrorStatus(err), err.Error())
		return
	}
	if !validSkillName(body.Name) {
		writeErr(w, 400, "skill name must be 1-64 lowercase alphanumeric/hyphen characters, not starting/ending/doubling hyphens")
		return
	}
	if strings.TrimSpace(body.Description) == "" {
		writeErr(w, 400, "description is required")
		return
	}
	skillPath := filepath.Join(s.skillDir, body.Name)
	if _, err := os.Stat(skillPath); err == nil {
		writeErr(w, 409, "skill already exists")
		return
	}
	if err := os.MkdirAll(skillPath, skillSubdirMode); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if err := os.WriteFile(filepath.Join(skillPath, "SKILL.md"), []byte(newSkillMD(body)), skillFileMode); err != nil {
		if rmErr := os.RemoveAll(skillPath); rmErr != nil {
			log.Printf("[skills] failed to remove %s after a failed write: %v", body.Name, rmErr)
		}
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 201, map[string]any{"name": body.Name})
}

// newSkillMD makes a SKILL.md in the agentskills.io format:
//
//	YAML frontmatter: name (required), description (required),
//	                  license, compatibility (optional)
//	Markdown body:    step-by-step instructions
func newSkillMD(body createSkillRequest) string {
	var sb strings.Builder
	sb.WriteString("---\n")
	fmt.Fprintf(&sb, "name: %s\n", body.Name)
	fmt.Fprintf(&sb, "description: %s\n", body.Description)
	if body.License != "" {
		fmt.Fprintf(&sb, "license: %s\n", body.License)
	}
	if body.Compatibility != "" {
		fmt.Fprintf(&sb, "compatibility: %s\n", body.Compatibility)
	}
	// mcps: the MCP servers that this skill unlocks when it loads (skill-gated deferred tools).
	if mcps := cleanStrs(body.MCPs); len(mcps) > 0 {
		fmt.Fprintf(&sb, "mcps: %s\n", strings.Join(mcps, ", "))
	}
	sb.WriteString("---\n")
	if strings.TrimSpace(body.Instructions) != "" {
		sb.WriteString(body.Instructions)
	} else {
		// Write a minimal Markdown body, so the file is useful at once.
		fmt.Fprintf(&sb, "## %s\n\n", body.Name)
		sb.WriteString("<!-- Describe step-by-step instructions in Markdown. -->\n\n")
		sb.WriteString("1. \n2. \n3. \n")
	}
	return sb.String()
}

// fsUpdateSkillMeta writes again the SKILL.md frontmatter fields that are safe to
// change, and does not touch the instruction body: mcps, license, compatibility,
// description. It changes only the fields that are in the request body, and keeps the other
// fields. The function makes the full frontmatter again from the
// parsed values, so the write replaces the frontmatter cleanly and does not patch lines.
func (s *Server) fsUpdateSkillMeta(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	name := r.PathValue("name")
	if !validSkillName(name) {
		writeErr(w, 400, "invalid skill name")
		return
	}
	var body struct {
		MCPs          *[]string `json:"mcps"`
		Description   *string   `json:"description"`
		License       *string   `json:"license"`
		Compatibility *string   `json:"compatibility"`
	}
	if err := decodeBody(w, r, defaultAPIMaxBodyBytes, "#UpdateSkillRequest", &body); err != nil {
		writeErr(w, bodyErrorStatus(err), err.Error())
		return
	}
	skillMD := filepath.Join(s.skillDir, name, "SKILL.md")
	raw, err := os.ReadFile(filepath.Clean(skillMD))
	if err != nil {
		writeErr(w, 404, "skill not found")
		return
	}
	updated, err := rewriteSkillFrontmatter(raw, body.MCPs, body.Description, body.License, body.Compatibility)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if err := rewriteSkillFile(skillMD, updated); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// rewriteSkillFile writes data to the skill file at file, the same as os.WriteFile with skillFileMode.
// The data comes from the old file, so gosec marks it as tainted, but data is never a path.
func rewriteSkillFile(file string, data []byte) (err error) {
	f, err := os.OpenFile(filepath.Clean(file), os.O_WRONLY|os.O_CREATE|os.O_TRUNC, skillFileMode)
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := f.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	_, err = f.Write(data)
	return err
}

// frontmatterPair is one line of a SKILL.md frontmatter. A line that is not a key has an empty k.
type frontmatterPair struct{ k, v string }

// rewriteSkillFrontmatter parses the SKILL.md YAML frontmatter and replaces the
// fields that it gets as non-nil pointers. It keeps the instruction body (after the last ---)
// as it is. It returns an error if the file has no frontmatter that it can find.
func rewriteSkillFrontmatter(content []byte, mcps *[]string, description, license, compatibility *string) ([]byte, error) {
	lines := strings.Split(string(content), "\n")
	if len(lines) < 2 || strings.TrimSpace(lines[0]) != "---" {
		return nil, fmt.Errorf("SKILL.md has no YAML frontmatter")
	}
	fmEnd := -1
	for i := 1; i < len(lines); i++ {
		if strings.TrimSpace(lines[i]) == "---" {
			fmEnd = i
			break
		}
	}
	if fmEnd < 0 {
		return nil, fmt.Errorf("SKILL.md frontmatter is not closed")
	}
	pairs := parseFrontmatterPairs(lines[1:fmEnd])
	// Apply the changes (nil pointer = no change).
	pairs = setFrontmatterValue(pairs, "description", description)
	pairs = setFrontmatterValue(pairs, "license", license)
	pairs = setFrontmatterValue(pairs, "compatibility", compatibility)
	if mcps != nil {
		pairs = setFrontmatterMCPs(pairs, cleanStrs(*mcps))
	}
	return renderSkillFrontmatter(pairs, lines[fmEnd+1:]), nil
}

// parseFrontmatterPairs collects the key → value pairs of the frontmatter lines. It keeps unknown keys,
// and it keeps the lines that are not keys as they are.
func parseFrontmatterPairs(lines []string) []frontmatterPair {
	var pairs []frontmatterPair
	for _, l := range lines {
		if idx := strings.IndexByte(l, ':'); idx >= 0 {
			pairs = append(pairs, frontmatterPair{strings.TrimSpace(l[:idx]), strings.TrimSpace(l[idx+1:])})
		} else if strings.TrimSpace(l) != "" {
			pairs = append(pairs, frontmatterPair{"", l})
		}
	}
	return pairs
}

// setFrontmatterValue sets key to the trimmed *val. A nil val changes nothing.
func setFrontmatterValue(pairs []frontmatterPair, key string, val *string) []frontmatterPair {
	if val == nil {
		return pairs
	}
	for i, p := range pairs {
		if p.k == key {
			pairs[i].v = strings.TrimSpace(*val)
			return pairs
		}
	}
	return append(pairs, frontmatterPair{key, strings.TrimSpace(*val)})
}

// setFrontmatterMCPs removes the old mcps line and adds the cleaned list when it is not empty.
func setFrontmatterMCPs(pairs []frontmatterPair, cleaned []string) []frontmatterPair {
	filtered := pairs[:0]
	for _, p := range pairs {
		if p.k != "mcps" {
			filtered = append(filtered, p)
		}
	}
	if len(cleaned) > 0 {
		filtered = append(filtered, frontmatterPair{"mcps", strings.Join(cleaned, ", ")})
	}
	return filtered
}

// renderSkillFrontmatter writes the frontmatter pairs between two --- lines, and then the body lines.
func renderSkillFrontmatter(pairs []frontmatterPair, body []string) []byte {
	var sb strings.Builder
	sb.WriteString("---\n")
	for _, p := range pairs {
		if p.k == "" {
			sb.WriteString(p.v)
		} else {
			fmt.Fprintf(&sb, "%s: %s", p.k, p.v)
		}
		sb.WriteByte('\n')
	}
	sb.WriteString("---\n")
	if len(body) > 0 {
		sb.WriteString(strings.Join(body, "\n"))
	}
	return []byte(sb.String())
}

// Safety caps of a zip upload (they stop zip bombs and archives that are too large).
const (
	maxSkillZipBytes   = 20 << 20  // 20MB compressed request body
	maxSkillTotalBytes = 100 << 20 // 100MB total uncompressed
	maxSkillFileBytes  = 20 << 20  // 20MB per extracted file
	maxSkillEntries    = 4000      // max files in the archive
)

// skillNameFromFrontmatter gets the `name:` value from the YAML frontmatter of a SKILL.md
// (the block between the first two `---` lines). "" if it is not there.
func skillNameFromFrontmatter(md []byte) string {
	lines := strings.Split(string(md), "\n")
	inFM := false
	for _, ln := range lines {
		t := strings.TrimSpace(ln)
		if t == "---" {
			if !inFM {
				inFM = true
				continue
			}
			break // end of frontmatter
		}
		if inFM && strings.HasPrefix(t, "name:") {
			v := strings.TrimSpace(strings.TrimPrefix(t, "name:"))
			return strings.Trim(v, `"'`) // The function also accepts a quoted value (name: "my-skill").
		}
	}
	return ""
}

// skillUploadError is a failed skill upload with the HTTP status and the message for the client.
type skillUploadError struct {
	status int
	msg    string
}

func (e *skillUploadError) Error() string { return e.msg }

// fsUploadSkill installs a skill from an uploaded .zip. The archive must have a
// SKILL.md (at the root or under a single top-level dir). The skill name comes
// from the `name:` frontmatter of that file (else from the top dir or the zip name).
// skillRelPath checks each entry path, which stops a zip slip. A set
// of size and count caps stops zip bombs. POST ?overwrite=true replaces an
// old skill with the same name.
func (s *Server) fsUploadSkill(w http.ResponseWriter, r *http.Request) {
	assert.That(s != nil && w != nil && r != nil, "server, writer, and request must not be nil")
	r.Body = http.MaxBytesReader(w, r.Body, maxSkillZipBytes)
	buf, filename, err := readSkillUpload(r)
	if err != nil {
		writeSkillUploadErr(w, err)
		return
	}
	zr, err := newSkillZipReader(buf)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	// The entries have UTF-8 names (the function can also read GBK archives), and they do not include archiver junk.
	entriesAll := skillZipEntries(zr)
	if methodErr := checkSkillZipMethods(entriesAll); methodErr != nil {
		writeErr(w, 400, methodErr.Error())
		return
	}
	name, prefix, err := skillUploadName(entriesAll, filename)
	if err != nil {
		writeSkillUploadErr(w, err)
		return
	}
	skillPath := filepath.Join(s.skillDir, name)
	overwrite := r.URL.Query().Get("overwrite") == "true"
	if _, statErr := os.Stat(skillPath); statErr == nil && !overwrite {
		writeErr(w, 409, "skill already exists: "+name+" (confirm and retry to overwrite)")
		return
	}
	entries, err := s.installSkillZip(entriesAll, prefix, skillPath, overwrite)
	if err != nil {
		writeSkillUploadErr(w, err)
		return
	}
	writeJSON(w, 201, map[string]any{"name": name, "files": entries})
}

// writeSkillUploadErr writes err with the status of a skillUploadError, else with 500.
func writeSkillUploadErr(w http.ResponseWriter, err error) {
	var upErr *skillUploadError
	if errors.As(err, &upErr) {
		writeErr(w, upErr.status, upErr.msg)
		return
	}
	writeErr(w, 500, err.Error())
}

// readSkillUpload reads the uploaded file of the "file" form field. It returns the bytes and the file name.
func readSkillUpload(r *http.Request) (buf []byte, filename string, err error) {
	file, hdr, err := r.FormFile("file")
	if err != nil {
		return nil, "", &skillUploadError{400, "missing upload file (form field file) or size limit exceeded"}
	}
	defer func() {
		if closeErr := file.Close(); closeErr != nil {
			log.Printf("[skills] failed to close the uploaded file: %v", closeErr)
		}
	}()
	buf, err = io.ReadAll(file)
	if err != nil {
		return nil, "", &skillUploadError{400, err.Error()}
	}
	return buf, hdr.Filename, nil
}

// skillUploadName finds the skill root in the archive and gets the skill name.
// The shallowest SKILL.md marks the root. prefix is the root directory with a "/" at the end, or "".
func skillUploadName(entriesAll []skillZipEntry, filename string) (name, prefix string, err error) {
	var skillMD *skillZipEntry
	for i := range entriesAll {
		e := &entriesAll[i]
		if path.Base(e.name) != "SKILL.md" {
			continue
		}
		if skillMD == nil || strings.Count(e.name, "/") < strings.Count(skillMD.name, "/") {
			skillMD = e
		}
	}
	if skillMD == nil {
		return "", "", &skillUploadError{400, "SKILL.md not found in the archive"}
	}
	root := path.Dir(skillMD.name) // "." when SKILL.md is at the zip root
	if root != "." {
		prefix = root + "/"
	}
	// Get the skill name from the SKILL.md frontmatter and check it.
	md, err := readZipEntry(skillMD.f)
	if err != nil {
		return "", "", &skillUploadError{400, "failed to read SKILL.md: " + err.Error()}
	}
	name = skillNameFromFrontmatter(md)
	if name == "" && prefix != "" {
		name = path.Base(strings.TrimSuffix(prefix, "/"))
	}
	if name == "" {
		base := path.Base(filepath.ToSlash(filename))
		name = strings.TrimSuffix(base, path.Ext(base))
	}
	if !validSkillName(name) {
		return "", "", &skillUploadError{400, "invalid skill name (taken from the name field of SKILL.md): " + name +
			" (at most 64 characters, starting with a letter, using only lowercase letters/digits/hyphens or non-ASCII letters such as Chinese; no spaces, dots or path separators)"}
	}
	return name, prefix, nil
}

// installSkillZip extracts the skill files into a temp dir first, and then moves the dir atomically into place.
// So a bad entry stops the full upload and leaves no half-written skill. It returns the count of files.
func (s *Server) installSkillZip(entriesAll []skillZipEntry, prefix, skillPath string, overwrite bool) (int, error) {
	if err := os.MkdirAll(s.skillDir, skillSubdirMode); err != nil {
		log.Printf("[skills] failed to make the skill directory: %v", err)
	}
	tmp, err := os.MkdirTemp(s.skillDir, ".upload-*")
	if err != nil {
		return 0, err
	}
	defer func() {
		// This does nothing after a successful rename.
		if rmErr := os.RemoveAll(tmp); rmErr != nil {
			log.Printf("[skills] failed to remove the upload temp dir: %v", rmErr)
		}
	}()
	entries, err := extractSkillZip(entriesAll, prefix, tmp)
	if err != nil {
		return 0, err
	}
	if _, err := os.Stat(filepath.Join(tmp, "SKILL.md")); err != nil {
		return 0, &skillUploadError{400, "SKILL.md missing after extraction"}
	}
	if overwrite {
		if rmErr := os.RemoveAll(skillPath); rmErr != nil {
			log.Printf("[skills] failed to remove the old skill before the overwrite: %v", rmErr)
		}
	}
	if err := os.Rename(tmp, skillPath); err != nil {
		return 0, &skillUploadError{500, "install failed: " + err.Error()}
	}
	return entries, nil
}

// extractSkillZip writes the entries under prefix into tmp. It checks each path, the count of files,
// and the size of each file and of all files. It returns the count of files.
func extractSkillZip(entriesAll []skillZipEntry, prefix, tmp string) (int, error) {
	var total int64
	entries := 0
	for _, e := range entriesAll {
		// Only the files under the skill root; skip all that is outside it.
		if prefix != "" && !strings.HasPrefix(e.name, prefix) {
			continue
		}
		rel := strings.TrimPrefix(e.name, prefix)
		if rel == "" {
			continue
		}
		clean, msg := skillRelPath(rel)
		if msg != "" {
			return 0, &skillUploadError{400, "archive contains invalid path " + e.name + ": " + msg}
		}
		entries++
		if entries > maxSkillEntries {
			return 0, &skillUploadError{400, "archive contains too many files"}
		}
		if e.f.UncompressedSize64 > maxSkillFileBytes {
			return 0, &skillUploadError{400, "file too large: " + rel}
		}
		n, err := extractSkillEntry(e.f, filepath.Join(tmp, clean))
		if err != nil {
			return 0, err
		}
		total += n
		if total > maxSkillTotalBytes {
			return 0, &skillUploadError{400, "archive is too large once extracted"}
		}
	}
	return entries, nil
}

// extractSkillEntry writes one zip entry to dst, and reads at most maxSkillFileBytes+1 bytes.
// It returns the count of written bytes.
func extractSkillEntry(f *zip.File, dst string) (n int64, err error) {
	if mkErr := os.MkdirAll(filepath.Dir(dst), skillSubdirMode); mkErr != nil {
		return 0, mkErr
	}
	rc, err := f.Open()
	if err != nil {
		return 0, err
	}
	defer func() {
		if closeErr := rc.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	out, err := os.Create(filepath.Clean(dst))
	if err != nil {
		return 0, err
	}
	n, err = io.Copy(out, io.LimitReader(rc, maxSkillFileBytes+1))
	if closeErr := out.Close(); closeErr != nil && err == nil {
		err = closeErr
	}
	return n, err
}

// readZipEntry reads the bytes of a single entry (capped). It takes the *zip.File and not
// a name, because zr.Open refuses names that are not valid UTF-8 (archives with GBK names).
func readZipEntry(f *zip.File) (data []byte, err error) {
	rc, err := f.Open()
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := rc.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	return io.ReadAll(io.LimitReader(rc, maxSkillFileBytes))
}

func (s *Server) fsDeleteSkill(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	name := r.PathValue("name")
	if !validSkillName(name) {
		writeErr(w, 400, "invalid skill name")
		return
	}
	if err := pg.DeleteSkillVisibility(name); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if err := os.RemoveAll(filepath.Join(s.skillDir, name)); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"deleted": name})
}

// skillPathBlocked lists the ASCII characters that a skill-relative path must not have.
// '\' is a Windows separator. '%' stops double-URL-encoding tricks.
// The net/http package of Go URL-decodes PathValue one time (%2F→/ %2e→.). So when an attacker sends
// %252e%252e, it gets here as the literal "%2e%2e", and the function refuses it because of the '%'.
// '#' and '?' cut the path when it goes back through a URL. Windows file systems reserve the other characters.
const skillPathBlocked = `\%#?*:"<>|`

// skillPathRune tells if r can be in a skill path that a client sends.
// It is a blacklist over Unicode and not an ASCII whitelist, so that Chinese (and all
// other scripts) file names work. It still refuses all that makes a path check hard:
// control and format characters, look-alike whitespace, separators.
func skillPathRune(r rune) bool {
	switch {
	case r < 0x20, r == 0x7f, r == utf8.RuneError:
		return false // NUL & control characters, invalid UTF-8
	case strings.ContainsRune(skillPathBlocked, r):
		return false
	case unicode.Is(unicode.Cf, r), unicode.Is(unicode.Co, r), unicode.Is(unicode.Cs, r):
		return false // zero-width joiners, bidi overrides (RLO file-name fakes), private use
	case r != ' ' && unicode.IsSpace(r):
		return false // NBSP / full-width space and the like: they look like a space but are not
	}
	return true
}

// maxSkillPathLen caps a relative path, so a pathological name cannot get to the syscall.
const maxSkillPathLen = 512

// skillRelPath checks a relative file path that the client sends.
// It returns the cleaned path and an empty error string when the path is correct.
// The order of the checks is important: the character check comes first (before Clean), so encoding tricks
// cannot stay after Clean.
func skillRelPath(file string) (clean, msg string) {
	// 1. Character check, before Clean. It stops null bytes, backslash,
	//    '%', control characters and unicode look-alikes; CJK names pass through.
	if file == "" || len(file) > maxSkillPathLen {
		return "", "invalid path: empty or too long"
	}
	if !utf8.ValidString(file) {
		return "", "invalid path: not valid UTF-8"
	}
	for _, r := range file {
		if !skillPathRune(r) {
			return "", "invalid path: illegal character " + strconv.QuoteRune(r)
		}
	}
	// 2. Refuse ".." explicitly. The whitelist above already stops an encoding bypass,
	//    but this check stays, so the intent is clear to reviewers.
	if strings.Contains(file, "..") {
		return "", "invalid path: '..' not allowed"
	}
	// 3. Refuse a slash at the start and empty segments (double slash).
	//    A slash at the start stays after filepath.Clean as an absolute path.
	if strings.HasPrefix(file, "/") || strings.Contains(file, "//") {
		return "", "invalid path: must be relative with no empty segments"
	}
	// 4. Make it normal as a URL/API path, not as a host file system path. API paths
	//    always use '/', also when Lantern runs on Windows. The file system calls
	//    below accept this canonical form through filepath.Join.
	clean = path.Clean(file)
	if clean == "." || path.IsAbs(clean) || strings.HasPrefix(clean, "..") {
		return "", "invalid path"
	}
	return clean, ""
}

// walkSkillFiles returns all entries under root, relative to root and sorted.
// It also gives the files in subdirectories (scripts/, references/, assets/, etc.).
// A directory has a "/" at the end, so the frontend can tell it from a file
// and show empty folders in the tree.
func walkSkillFiles(root string) ([]string, error) {
	var entries []string
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			// Skip an entry that the walk cannot read.
			log.Printf("[skills] skipped an entry that cannot be read: %v", err)
			return nil
		}
		rel, relErr := filepath.Rel(root, path)
		if relErr != nil {
			log.Printf("[skills] skipped an entry with no relative path: %v", relErr)
			return nil
		}
		if rel == "." {
			return nil
		}
		// The file list is an HTTP API contract. Its frontend splits
		// paths on '/'. filepath.Rel uses '\\' on Windows, so make the value normal before
		// it leaves the backend.
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			entries = append(entries, rel+"/")
		} else {
			entries = append(entries, rel)
		}
		return nil
	})
	return entries, err
}
