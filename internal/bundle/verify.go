package bundle

import (
	"archive/zip"
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	maxVerifyArchiveBytes = int64(512 * 1024 * 1024)
	maxVerifyEntryBytes   = uint64(100 * 1024 * 1024)
	maxVerifyEntries      = 1000
)

type VerifyReport struct {
	BundleName      string
	FilesChecked    int
	BytesChecked    int64
	ChecksumChecked bool
	Redactions      int
}

func Verify(archivePath, checksumPath string) (VerifyReport, error) {
	info, err := os.Stat(archivePath)
	if err != nil {
		return VerifyReport{}, fmt.Errorf("inspect archive: %w", err)
	}
	if !info.Mode().IsRegular() {
		return VerifyReport{}, errors.New("archive is not a regular file")
	}
	if info.Size() > maxVerifyArchiveBytes {
		return VerifyReport{}, fmt.Errorf("archive exceeds verification limit of %d bytes", maxVerifyArchiveBytes)
	}

	report := VerifyReport{}
	if checksumPath == "" {
		candidate := archivePath + ".sha256"
		if _, err := os.Stat(candidate); err == nil {
			checksumPath = candidate
		} else if !errors.Is(err, os.ErrNotExist) {
			return VerifyReport{}, fmt.Errorf("inspect checksum: %w", err)
		}
	}
	if checksumPath != "" {
		if err := verifySidecar(archivePath, checksumPath); err != nil {
			return VerifyReport{}, err
		}
		report.ChecksumChecked = true
	}

	zr, err := zip.OpenReader(archivePath)
	if err != nil {
		return VerifyReport{}, fmt.Errorf("open ZIP archive: %w", err)
	}
	defer zr.Close()
	if len(zr.File) == 0 || len(zr.File) > maxVerifyEntries {
		return VerifyReport{}, fmt.Errorf("archive entry count %d is outside allowed range 1..%d", len(zr.File), maxVerifyEntries)
	}

	entries := make(map[string][]byte, len(zr.File))
	var total uint64
	for _, file := range zr.File {
		if err := validateArchiveEntry(file.Name); err != nil {
			return VerifyReport{}, fmt.Errorf("unsafe archive entry %q: %w", file.Name, err)
		}
		if _, exists := entries[file.Name]; exists {
			return VerifyReport{}, fmt.Errorf("duplicate archive entry %q", file.Name)
		}
		if file.UncompressedSize64 > maxVerifyEntryBytes {
			return VerifyReport{}, fmt.Errorf("archive entry %q exceeds %d bytes", file.Name, maxVerifyEntryBytes)
		}
		total += file.UncompressedSize64
		if total > uint64(maxVerifyArchiveBytes) {
			return VerifyReport{}, errors.New("uncompressed archive exceeds verification limit")
		}
		data, err := readZipEntry(file)
		if err != nil {
			return VerifyReport{}, fmt.Errorf("read archive entry %q: %w", file.Name, err)
		}
		entries[file.Name] = data
	}

	manifestData, exists := entries[manifestName]
	if !exists {
		return VerifyReport{}, fmt.Errorf("missing %s", manifestName)
	}
	var manifest Manifest
	decoder := json.NewDecoder(bytes.NewReader(manifestData))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&manifest); err != nil {
		return VerifyReport{}, fmt.Errorf("decode manifest: %w", err)
	}
	if err := ensureJSONEOF(decoder); err != nil {
		return VerifyReport{}, err
	}
	if manifest.SchemaVersion != SchemaVersion {
		return VerifyReport{}, fmt.Errorf("unsupported manifest schema_version %d", manifest.SchemaVersion)
	}
	if err := validateManifest(manifest); err != nil {
		return VerifyReport{}, err
	}
	if manifest.NetworkUsed || manifest.CommandsExecuted {
		return VerifyReport{}, errors.New("manifest violates ScrubProof v1 safety invariants")
	}
	if strings.TrimSpace(manifest.BundleName) == "" {
		return VerifyReport{}, errors.New("manifest bundle_name is empty")
	}

	review, exists := entries[reviewName]
	if !exists {
		return VerifyReport{}, fmt.Errorf("missing %s", reviewName)
	}
	if sumHex(review) != manifest.ReviewSHA256 {
		return VerifyReport{}, errors.New("REVIEW.md hash does not match manifest")
	}

	expected := map[string]struct{}{manifestName: {}, reviewName: {}}
	redactor, err := NewRedactor(RedactionConfig{Emails: boolPointer(containsString(manifest.RedactionRules, "email")), IPAddresses: containsString(manifest.RedactionRules, "ip_address")})
	if err != nil {
		return VerifyReport{}, err
	}
	for _, declared := range manifest.Files {
		if err := validateArchiveEntry(declared.Path); err != nil {
			return VerifyReport{}, fmt.Errorf("unsafe manifest path %q: %w", declared.Path, err)
		}
		if !strings.HasPrefix(declared.Path, "evidence/") {
			return VerifyReport{}, fmt.Errorf("manifest file is outside evidence/: %q", declared.Path)
		}
		if _, duplicate := expected[declared.Path]; duplicate {
			return VerifyReport{}, fmt.Errorf("duplicate manifest file %q", declared.Path)
		}
		expected[declared.Path] = struct{}{}
		data, present := entries[declared.Path]
		if !present {
			return VerifyReport{}, fmt.Errorf("declared file is missing: %q", declared.Path)
		}
		if int64(len(data)) != declared.Bytes {
			return VerifyReport{}, fmt.Errorf("size mismatch for %q", declared.Path)
		}
		if sumHex(data) != declared.SHA256 {
			return VerifyReport{}, fmt.Errorf("SHA-256 mismatch for %q", declared.Path)
		}
		if !utf8.Valid(data) || bytes.IndexByte(data, 0) >= 0 {
			return VerifyReport{}, fmt.Errorf("declared evidence is binary or non-UTF-8: %q", declared.Path)
		}
		for id, count := range declared.Redactions {
			if count < 0 || !containsString(manifest.RedactionRules, id) {
				return VerifyReport{}, fmt.Errorf("invalid redaction count for rule %q in %q", id, declared.Path)
			}
		}
		if findings := residualFindingsForManifest(redactor, manifest, string(data)); len(findings) > 0 {
			return VerifyReport{}, fmt.Errorf("known residual sensitive patterns in %q: %s", declared.Path, strings.Join(findings, ", "))
		}
		report.FilesChecked++
		report.BytesChecked += int64(len(data))
		report.Redactions += countRedactions(declared.Redactions)
	}
	if report.BytesChecked != manifest.TotalBytes {
		return VerifyReport{}, errors.New("manifest total_bytes does not match declared files")
	}
	aggregated := make(map[string]int)
	for _, declared := range manifest.Files {
		for id, count := range declared.Redactions {
			aggregated[id] += count
		}
	}
	if !equalCounts(aggregated, manifest.Redactions) {
		return VerifyReport{}, errors.New("manifest redaction totals do not match per-file counts")
	}
	for name := range entries {
		if _, declared := expected[name]; !declared {
			return VerifyReport{}, fmt.Errorf("undeclared archive entry %q", name)
		}
	}
	_, hasEnvironment := entries["evidence/environment.json"]
	if hasEnvironment != (len(manifest.Environment) > 0) {
		return VerifyReport{}, errors.New("environment evidence does not match manifest selection")
	}
	_, hasSystem := entries["evidence/system.json"]
	if hasSystem != manifest.SystemIncluded {
		return VerifyReport{}, errors.New("system evidence does not match manifest selection")
	}
	report.BundleName = manifest.BundleName
	return report, nil
}

func residualFindingsForManifest(base *Redactor, manifest Manifest, input string) []string {
	set := make(map[string]struct{})
	for _, id := range base.ResidualFindings(input) {
		set[id] = struct{}{}
	}
	for _, id := range manifest.RedactionRules {
		if strings.HasPrefix(id, "custom_") {
			// Custom regexes are intentionally not embedded in a shareable bundle. A receiver can
			// verify their declared use and counts, but only the bundle creator can rerun them.
			continue
		}
	}
	findings := make([]string, 0, len(set))
	for id := range set {
		findings = append(findings, id)
	}
	sort.Strings(findings)
	return findings
}

func validateArchiveEntry(name string) error {
	if name == "" || containsControl(name) || strings.Contains(name, `\`) || strings.Contains(name, ":") || strings.HasPrefix(name, "/") {
		return errors.New("entry must be a relative forward-slash path")
	}
	if path.Clean(name) != name || name == "." || strings.HasPrefix(name, "../") || !fs.ValidPath(name) {
		return errors.New("entry contains traversal or non-canonical segments")
	}
	return nil
}

func validateManifest(manifest Manifest) error {
	if strings.TrimSpace(manifest.BundleName) == "" || len(manifest.BundleName) > 128 || containsControl(manifest.BundleName) {
		return errors.New("manifest bundle_name is invalid")
	}
	if strings.TrimSpace(manifest.ToolVersion) == "" || containsControl(manifest.ToolVersion) {
		return errors.New("manifest tool_version is invalid")
	}
	if _, err := time.Parse(time.RFC3339, manifest.CreatedAt); err != nil {
		return errors.New("manifest created_at is not RFC 3339")
	}
	if manifest.Limits.MaxFileBytes <= 0 || manifest.Limits.MaxTotalBytes <= 0 || manifest.Limits.MaxFileBytes > manifest.Limits.MaxTotalBytes {
		return errors.New("manifest limits are invalid")
	}
	if len(manifest.Files) == 0 {
		return errors.New("manifest declares no evidence files")
	}
	if !sort.StringsAreSorted(manifest.RedactionRules) {
		return errors.New("manifest redaction_rules are not sorted")
	}
	seenRules := make(map[string]struct{}, len(manifest.RedactionRules))
	for _, id := range manifest.RedactionRules {
		if _, exists := seenRules[id]; exists {
			return fmt.Errorf("duplicate manifest redaction rule %q", id)
		}
		seenRules[id] = struct{}{}
		if strings.HasPrefix(id, "custom_") {
			if !envNamePattern.MatchString(strings.TrimPrefix(id, "custom_")) {
				return fmt.Errorf("invalid custom redaction rule %q", id)
			}
		}
	}
	mandatory, err := NewRedactor(RedactionConfig{Emails: boolPointer(false)})
	if err != nil {
		return err
	}
	for _, rule := range mandatory.rules {
		if _, exists := seenRules[rule.id]; !exists {
			return fmt.Errorf("manifest omits mandatory redaction rule %q", rule.id)
		}
	}
	for i, name := range manifest.Environment {
		if !envNamePattern.MatchString(name) {
			return fmt.Errorf("manifest environment name %q is invalid", name)
		}
		if i > 0 && manifest.Environment[i-1] >= name {
			return errors.New("manifest environment names are not sorted and unique")
		}
	}
	for _, file := range manifest.Files {
		if file.Bytes < 0 || file.Bytes > manifest.Limits.MaxFileBytes {
			return fmt.Errorf("manifest file size is outside policy limits: %q", file.Path)
		}
	}
	if manifest.TotalBytes < 0 || manifest.TotalBytes > manifest.Limits.MaxTotalBytes {
		return errors.New("manifest total_bytes is outside policy limits")
	}
	return nil
}

func readZipEntry(file *zip.File) ([]byte, error) {
	r, err := file.Open()
	if err != nil {
		return nil, err
	}
	defer r.Close()
	data, err := io.ReadAll(io.LimitReader(r, int64(maxVerifyEntryBytes)+1))
	if err != nil {
		return nil, err
	}
	if uint64(len(data)) > maxVerifyEntryBytes {
		return nil, errors.New("entry expanded beyond verification limit")
	}
	return data, nil
}

func verifySidecar(archivePath, checksumPath string) error {
	f, err := os.Open(checksumPath)
	if err != nil {
		return fmt.Errorf("open checksum: %w", err)
	}
	defer f.Close()
	scanner := bufio.NewScanner(io.LimitReader(f, 4096))
	if !scanner.Scan() {
		if err := scanner.Err(); err != nil {
			return fmt.Errorf("read checksum: %w", err)
		}
		return errors.New("checksum file is empty")
	}
	fields := strings.Fields(scanner.Text())
	if len(fields) != 2 || len(fields[0]) != 64 {
		return errors.New("checksum file must contain '<sha256>  <filename>'")
	}
	if filepath.Base(archivePath) != strings.TrimPrefix(fields[1], "*") {
		return errors.New("checksum filename does not match archive")
	}
	actual, err := hashFile(archivePath)
	if err != nil {
		return err
	}
	if !strings.EqualFold(fields[0], actual) {
		return errors.New("archive SHA-256 does not match checksum file")
	}
	return nil
}

func boolPointer(value bool) *bool { return &value }

func containsString(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}

func equalCounts(left, right map[string]int) bool {
	if len(left) != len(right) {
		return false
	}
	for key, value := range left {
		if right[key] != value {
			return false
		}
	}
	return true
}
