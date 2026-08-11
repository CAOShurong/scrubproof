package bundle

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

const manifestName = "scrubproof-manifest.json"
const reviewName = "REVIEW.md"

type Manifest struct {
	SchemaVersion    int               `json:"schema_version"`
	BundleName       string            `json:"bundle_name"`
	CreatedAt        string            `json:"created_at"`
	ToolVersion      string            `json:"tool_version"`
	NetworkUsed      bool              `json:"network_used"`
	CommandsExecuted bool              `json:"commands_executed"`
	Files            []ManifestFile    `json:"files"`
	Environment      []string          `json:"environment,omitempty"`
	SystemIncluded   bool              `json:"system_included"`
	RedactionRules   []string          `json:"redaction_rules"`
	Redactions       map[string]int    `json:"redactions"`
	ReviewSHA256     string            `json:"review_sha256"`
	TotalBytes       int64             `json:"total_bytes"`
	Limits           ManifestLimits    `json:"limits"`
	Assurance        ManifestAssurance `json:"assurance"`
}

type ManifestFile struct {
	Path       string         `json:"path"`
	Bytes      int64          `json:"bytes"`
	SHA256     string         `json:"sha256"`
	Redactions map[string]int `json:"redactions"`
}

type ManifestLimits struct {
	MaxFileBytes  int64 `json:"max_file_bytes"`
	MaxTotalBytes int64 `json:"max_total_bytes"`
}

type ManifestAssurance struct {
	Meaning string `json:"meaning"`
	Caveat  string `json:"caveat"`
}

type BuildResult struct {
	ArchivePath  string
	ChecksumPath string
	SHA256       string
	Manifest     Manifest
}

type artifact struct {
	path string
	data []byte
}

func Build(cfg Config, outputPath, toolVersion string, now time.Time) (BuildResult, error) {
	if _, err := os.Stat(outputPath); err == nil {
		return BuildResult{}, fmt.Errorf("output already exists: %s", outputPath)
	} else if !errors.Is(err, os.ErrNotExist) {
		return BuildResult{}, fmt.Errorf("inspect output: %w", err)
	}
	checksumPath := outputPath + ".sha256"
	if _, err := os.Stat(checksumPath); err == nil {
		return BuildResult{}, fmt.Errorf("checksum output already exists: %s", checksumPath)
	} else if !errors.Is(err, os.ErrNotExist) {
		return BuildResult{}, fmt.Errorf("inspect checksum output: %w", err)
	}

	if _, err := Plan(cfg); err != nil {
		return BuildResult{}, err
	}
	redactor, err := NewRedactor(cfg.Redaction)
	if err != nil {
		return BuildResult{}, err
	}

	manifest := Manifest{
		SchemaVersion:    SchemaVersion,
		BundleName:       cfg.Bundle.Name,
		CreatedAt:        now.UTC().Format(time.RFC3339),
		ToolVersion:      toolVersion,
		NetworkUsed:      false,
		CommandsExecuted: false,
		Environment:      sortedEnvironment(cfg.Environment),
		SystemIncluded:   cfg.System,
		Redactions:       make(map[string]int),
		Limits: ManifestLimits{
			MaxFileBytes:  cfg.Bundle.MaxFileBytes,
			MaxTotalBytes: cfg.Bundle.MaxTotalBytes,
		},
		Assurance: ManifestAssurance{
			Meaning: "verify checks archive membership, declared hashes, the optional sidecar checksum, path safety, and known residual patterns",
			Caveat:  "pattern-based redaction cannot prove that unknown secrets or contextual personal information are absent",
		},
	}
	manifest.RedactionRules = redactionRuleIDs(redactor)

	artifacts := make([]artifact, 0, len(cfg.Files)+2)
	for _, selected := range cfg.Files {
		source := cfg.resolveSource(selected.Source)
		data, err := readRegularTextFile(source, cfg.Bundle.MaxFileBytes)
		if err != nil {
			return BuildResult{}, fmt.Errorf("read %q: %w", selected.Source, err)
		}
		sanitized, counts := redactor.Redact(string(data))
		if findings := redactor.ResidualFindings(sanitized); len(findings) > 0 {
			return BuildResult{}, fmt.Errorf("residual sensitive patterns in %q after redaction: %s", selected.Source, strings.Join(findings, ", "))
		}
		artifacts = append(artifacts, artifact{path: "evidence/" + selected.As, data: []byte(sanitized)})
		addManifestFile(&manifest, "evidence/"+selected.As, []byte(sanitized), counts)
	}

	if len(cfg.Environment) > 0 {
		environment := make(map[string]string, len(cfg.Environment))
		counts := make(map[string]int)
		for _, name := range sortedEnvironment(cfg.Environment) {
			value, present := os.LookupEnv(name)
			if !present {
				value = "<UNSET>"
			}
			sanitized, valueCounts := redactor.Redact(value)
			environment[name] = sanitized
			for id, count := range valueCounts {
				counts[id] += count
			}
		}
		data, err := json.MarshalIndent(environment, "", "  ")
		if err != nil {
			return BuildResult{}, fmt.Errorf("encode environment metadata: %w", err)
		}
		data = append(data, '\n')
		if findings := redactor.ResidualFindings(string(data)); len(findings) > 0 {
			return BuildResult{}, fmt.Errorf("residual sensitive patterns in selected environment values: %s", strings.Join(findings, ", "))
		}
		artifacts = append(artifacts, artifact{path: "evidence/environment.json", data: data})
		addManifestFile(&manifest, "evidence/environment.json", data, counts)
	}

	if cfg.System {
		systemData, err := json.MarshalIndent(map[string]string{
			"go_arch":    runtime.GOARCH,
			"go_os":      runtime.GOOS,
			"go_version": runtime.Version(),
		}, "", "  ")
		if err != nil {
			return BuildResult{}, fmt.Errorf("encode system metadata: %w", err)
		}
		systemData = append(systemData, '\n')
		artifacts = append(artifacts, artifact{path: "evidence/system.json", data: systemData})
		addManifestFile(&manifest, "evidence/system.json", systemData, map[string]int{})
	}

	sort.Slice(artifacts, func(i, j int) bool { return artifacts[i].path < artifacts[j].path })
	sort.Slice(manifest.Files, func(i, j int) bool { return manifest.Files[i].Path < manifest.Files[j].Path })
	if manifest.TotalBytes > cfg.Bundle.MaxTotalBytes {
		return BuildResult{}, fmt.Errorf("sanitized evidence totals %d bytes, exceeding max_total_bytes %d", manifest.TotalBytes, cfg.Bundle.MaxTotalBytes)
	}
	review := renderReview(manifest)
	manifest.ReviewSHA256 = sumHex(review)
	manifestJSON, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return BuildResult{}, fmt.Errorf("encode manifest: %w", err)
	}
	manifestJSON = append(manifestJSON, '\n')

	archiveArtifacts := append(append([]artifact(nil), artifacts...), artifact{path: reviewName, data: review}, artifact{path: manifestName, data: manifestJSON})
	sort.Slice(archiveArtifacts, func(i, j int) bool { return archiveArtifacts[i].path < archiveArtifacts[j].path })
	if err := writeAtomicZIP(outputPath, archiveArtifacts); err != nil {
		return BuildResult{}, err
	}
	archiveHash, err := hashFile(outputPath)
	if err != nil {
		return BuildResult{}, err
	}
	checksumData := []byte(fmt.Sprintf("%s  %s\n", archiveHash, filepath.Base(outputPath)))
	if err := writeAtomicFile(checksumPath, checksumData, 0o600); err != nil {
		_ = os.Remove(outputPath)
		return BuildResult{}, fmt.Errorf("write checksum: %w", err)
	}
	return BuildResult{ArchivePath: outputPath, ChecksumPath: checksumPath, SHA256: archiveHash, Manifest: manifest}, nil
}

func readRegularTextFile(filePath string, maxBytes int64) ([]byte, error) {
	before, err := os.Lstat(filePath)
	if err != nil {
		return nil, err
	}
	if before.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("symlink inputs are not allowed")
	}
	if !before.Mode().IsRegular() {
		return nil, errors.New("input is not a regular file")
	}
	if before.Size() > maxBytes {
		return nil, fmt.Errorf("input is %d bytes, exceeding limit %d", before.Size(), maxBytes)
	}
	f, err := os.Open(filePath)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("input grew beyond limit %d while being read", maxBytes)
	}
	after, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !os.SameFile(before, after) {
		return nil, errors.New("input changed identity while being read")
	}
	if !utf8.Valid(data) || bytes.IndexByte(data, 0) >= 0 {
		return nil, errors.New("binary or non-UTF-8 input is not allowed")
	}
	return data, nil
}

func addManifestFile(manifest *Manifest, filePath string, data []byte, counts map[string]int) {
	copyCounts := make(map[string]int, len(counts))
	for id, count := range counts {
		copyCounts[id] = count
		manifest.Redactions[id] += count
	}
	manifest.Files = append(manifest.Files, ManifestFile{
		Path:       filePath,
		Bytes:      int64(len(data)),
		SHA256:     sumHex(data),
		Redactions: copyCounts,
	})
	manifest.TotalBytes += int64(len(data))
}

func redactionRuleIDs(redactor *Redactor) []string {
	ids := make([]string, 0, len(redactor.rules))
	for _, rule := range redactor.rules {
		ids = append(ids, rule.id)
	}
	sort.Strings(ids)
	return ids
}

func renderReview(manifest Manifest) []byte {
	var out strings.Builder
	fmt.Fprintf(&out, "# Review before sharing: %s\n\n", manifest.BundleName)
	out.WriteString("ScrubProof made no network calls and executed no diagnostic commands. Review every listed file before sharing this archive.\n\n")
	out.WriteString("## Included evidence\n\n")
	for _, file := range manifest.Files {
		fmt.Fprintf(&out, "- `%s` — %d bytes, SHA-256 `%s`, %d redactions\n", file.Path, file.Bytes, file.SHA256, countRedactions(file.Redactions))
	}
	out.WriteString("\n## Redaction summary\n\n")
	if len(manifest.Redactions) == 0 {
		out.WriteString("- No configured pattern matched. This does not prove the evidence is non-sensitive.\n")
	} else {
		ids := make([]string, 0, len(manifest.Redactions))
		for id := range manifest.Redactions {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		for _, id := range ids {
			fmt.Fprintf(&out, "- `%s`: %d\n", id, manifest.Redactions[id])
		}
	}
	out.WriteString("\n## Important limit\n\n")
	out.WriteString("Pattern-based redaction can miss unknown credentials, business-sensitive text, names, or identifiers that need context to recognize. Verification checks declared hashes and known patterns; it is not proof that the bundle is safe for every recipient.\n")
	return []byte(out.String())
}

func countRedactions(counts map[string]int) int {
	total := 0
	for _, count := range counts {
		total += count
	}
	return total
}

func writeAtomicZIP(outputPath string, artifacts []artifact) error {
	dir := filepath.Dir(outputPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create output directory: %w", err)
	}
	temp, err := os.CreateTemp(dir, ".scrubproof-*.tmp")
	if err != nil {
		return fmt.Errorf("create temporary archive: %w", err)
	}
	tempPath := temp.Name()
	defer os.Remove(tempPath)
	if err := temp.Chmod(0o600); err != nil {
		temp.Close()
		return fmt.Errorf("set archive permissions: %w", err)
	}
	zw := zip.NewWriter(temp)
	for _, item := range artifacts {
		header := &zip.FileHeader{Name: item.path, Method: zip.Deflate}
		header.SetModTime(time.Date(1980, 1, 1, 0, 0, 0, 0, time.UTC))
		header.SetMode(0o600)
		entry, err := zw.CreateHeader(header)
		if err != nil {
			zw.Close()
			temp.Close()
			return fmt.Errorf("create archive entry %q: %w", item.path, err)
		}
		if _, err := entry.Write(item.data); err != nil {
			zw.Close()
			temp.Close()
			return fmt.Errorf("write archive entry %q: %w", item.path, err)
		}
	}
	if err := zw.Close(); err != nil {
		temp.Close()
		return fmt.Errorf("finalize archive: %w", err)
	}
	if err := temp.Sync(); err != nil {
		temp.Close()
		return fmt.Errorf("sync archive: %w", err)
	}
	if err := temp.Close(); err != nil {
		return fmt.Errorf("close archive: %w", err)
	}
	if err := os.Rename(tempPath, outputPath); err != nil {
		return fmt.Errorf("publish archive: %w", err)
	}
	return nil
}

func writeAtomicFile(outputPath string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(outputPath)
	temp, err := os.CreateTemp(dir, ".scrubproof-*.tmp")
	if err != nil {
		return err
	}
	tempPath := temp.Name()
	defer os.Remove(tempPath)
	if err := temp.Chmod(mode); err != nil {
		temp.Close()
		return err
	}
	if _, err := temp.Write(data); err != nil {
		temp.Close()
		return err
	}
	if err := temp.Sync(); err != nil {
		temp.Close()
		return err
	}
	if err := temp.Close(); err != nil {
		return err
	}
	return os.Rename(tempPath, outputPath)
}

func hashFile(filePath string) (string, error) {
	f, err := os.Open(filePath)
	if err != nil {
		return "", fmt.Errorf("open for hashing: %w", err)
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", fmt.Errorf("hash archive: %w", err)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func sumHex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}
