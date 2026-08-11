package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestInitDoesNotOverwrite(t *testing.T) {
	path := filepath.Join(t.TempDir(), "policy.json")
	var stdout, stderr bytes.Buffer
	if code := Run([]string{"init", "--output", path}, &stdout, &stderr); code != 0 {
		t.Fatalf("first init code=%d stderr=%s", code, stderr.String())
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"schema_version": 1`) {
		t.Fatalf("unexpected config: %s", data)
	}
	stdout.Reset()
	stderr.Reset()
	if code := Run([]string{"init", "--output", path}, &stdout, &stderr); code != 1 {
		t.Fatalf("second init code=%d, want 1", code)
	}
}

func TestUnknownCommandIsUsageError(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := Run([]string{"wat"}, &stdout, &stderr); code != 2 {
		t.Fatalf("code=%d, want 2", code)
	}
}
