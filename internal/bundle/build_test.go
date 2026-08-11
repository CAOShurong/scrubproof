package bundle

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestBuildAndVerifyEndToEnd(t *testing.T) {
	dir := t.TempDir()
	logsDir := filepath.Join(dir, "logs")
	if err := os.Mkdir(logsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	input := "ERROR user=alice@example.com home=C:\\Users\\Alice\\app token=ghp_abcdefghijklmnopqrstuvwxyz123456\n"
	if err := os.WriteFile(filepath.Join(logsDir, "app.log"), []byte(input), 0o600); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(dir, "scrubproof.json")
	writeTestConfig(t, configPath, map[string]any{
		"schema_version": 1,
		"bundle":         map[string]any{"name": "test-support"},
		"files":          []map[string]any{{"source": "logs/app.log", "as": "logs/app.log"}},
		"system":         true,
	})
	cfg, err := LoadConfig(configPath)
	if err != nil {
		t.Fatal(err)
	}
	output := filepath.Join(dir, "support.zip")
	result, err := Build(cfg, output, "test", time.Date(2026, 8, 12, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	if result.SHA256 == "" || result.Manifest.Redactions["github_token"] != 1 || result.Manifest.Redactions["email"] != 1 {
		t.Fatalf("unexpected build result: %#v", result)
	}
	report, err := Verify(output, "")
	if err != nil {
		t.Fatal(err)
	}
	if !report.ChecksumChecked || report.FilesChecked != 2 || report.Redactions < 3 {
		t.Fatalf("unexpected verify report: %#v", report)
	}
	contents := readZIPContents(t, output)
	for _, data := range contents {
		for _, secret := range []string{"alice@example.com", "C:\\Users\\Alice", "ghp_abcdefghijklmnopqrstuvwxyz123456"} {
			if bytes.Contains(data, []byte(secret)) {
				t.Fatalf("archive contains %q", secret)
			}
		}
	}
}

func TestBuildRejectsBinaryInputWithoutOutput(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "binary.dat"), []byte{0, 1, 2, 3}, 0o600); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(dir, "scrubproof.json")
	writeTestConfig(t, configPath, map[string]any{
		"schema_version": 1,
		"bundle":         map[string]any{"name": "binary"},
		"files":          []map[string]any{{"source": "binary.dat", "as": "binary.dat"}},
	})
	cfg, err := LoadConfig(configPath)
	if err != nil {
		t.Fatal(err)
	}
	output := filepath.Join(dir, "support.zip")
	_, err = Build(cfg, output, "test", time.Now())
	if err == nil || !strings.Contains(err.Error(), "binary or non-UTF-8") {
		t.Fatalf("error = %v", err)
	}
	if _, statErr := os.Stat(output); !os.IsNotExist(statErr) {
		t.Fatalf("failed build left output behind: %v", statErr)
	}
}

func TestSelectedEnvironmentValueIsRedactedAndVerifiable(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("SCRUBPROOF_TEST_TOKEN", "ghp_abcdefghijklmnopqrstuvwxyz123456")
	configPath := filepath.Join(dir, "scrubproof.json")
	writeTestConfig(t, configPath, map[string]any{
		"schema_version": 1,
		"bundle":         map[string]any{"name": "environment"},
		"environment":    []string{"SCRUBPROOF_TEST_TOKEN"},
	})
	cfg, err := LoadConfig(configPath)
	if err != nil {
		t.Fatal(err)
	}
	output := filepath.Join(dir, "support.zip")
	if _, err := Build(cfg, output, "test", time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(output, ""); err != nil {
		t.Fatal(err)
	}
	environment := readZIPContents(t, output)["evidence/environment.json"]
	if bytes.Contains(environment, []byte("ghp_abcdefghijklmnopqrstuvwxyz123456")) || !bytes.Contains(environment, []byte("[REDACTED:github_token:1]")) {
		t.Fatalf("unexpected environment evidence: %s", environment)
	}
}

func TestVerifyRejectsChangedArchiveAndUndeclaredEntry(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "scrubproof.json")
	writeTestConfig(t, configPath, map[string]any{
		"schema_version": 1,
		"bundle":         map[string]any{"name": "tamper"},
		"system":         true,
	})
	cfg, err := LoadConfig(configPath)
	if err != nil {
		t.Fatal(err)
	}
	original := filepath.Join(dir, "support.zip")
	if _, err := Build(cfg, original, "test", time.Now()); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(original)
	if err != nil {
		t.Fatal(err)
	}
	data[len(data)/2] ^= 0xff
	changed := filepath.Join(dir, "changed.zip")
	if err := os.WriteFile(changed, data, 0o600); err != nil {
		t.Fatal(err)
	}
	originalHash, err := hashFile(original)
	if err != nil {
		t.Fatal(err)
	}
	changedSidecar := changed + ".sha256"
	if err := os.WriteFile(changedSidecar, []byte(originalHash+"  changed.zip\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(changed, changedSidecar); err == nil || !strings.Contains(err.Error(), "does not match checksum") {
		t.Fatalf("expected sidecar checksum failure, got %v", err)
	}

	undeclared := filepath.Join(dir, "undeclared.zip")
	copyZIPWithExtra(t, original, undeclared, "surprise.txt", []byte("not declared"))
	if _, err := Verify(undeclared, ""); err == nil || !strings.Contains(err.Error(), "undeclared archive entry") {
		t.Fatalf("expected undeclared entry failure, got %v", err)
	}
}

func writeTestConfig(t *testing.T, filePath string, value any) {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filePath, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func readZIPContents(t *testing.T, filePath string) map[string][]byte {
	t.Helper()
	zr, err := zip.OpenReader(filePath)
	if err != nil {
		t.Fatal(err)
	}
	defer zr.Close()
	result := make(map[string][]byte, len(zr.File))
	for _, file := range zr.File {
		r, err := file.Open()
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(r)
		r.Close()
		if err != nil {
			t.Fatal(err)
		}
		result[file.Name] = data
	}
	return result
}

func copyZIPWithExtra(t *testing.T, source, destination, extraName string, extra []byte) {
	t.Helper()
	contents := readZIPContents(t, source)
	f, err := os.OpenFile(destination, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	for name, data := range contents {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	w, err := zw.Create(extraName)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(extra); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}
