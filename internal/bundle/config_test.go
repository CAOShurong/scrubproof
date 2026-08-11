package bundle

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadConfigRejectsUnknownFieldsAndUnsafePaths(t *testing.T) {
	tests := []struct {
		name    string
		content string
		want    string
	}{
		{
			name:    "unknown field",
			content: `{"schema_version":1,"bundle":{"name":"x"},"system":true,"surprise":true}`,
			want:    "unknown field",
		},
		{
			name:    "traversal",
			content: `{"schema_version":1,"bundle":{"name":"x"},"files":[{"source":"a","as":"../secret"}]}`,
			want:    "path traversal",
		},
		{
			name:    "invalid regex",
			content: `{"schema_version":1,"bundle":{"name":"x"},"system":true,"redaction":{"custom":[{"id":"x","pattern":"["}]}}`,
			want:    "missing closing",
		},
		{
			name:    "empty matching regex",
			content: `{"schema_version":1,"bundle":{"name":"x"},"system":true,"redaction":{"custom":[{"id":"x","pattern":"a*"}]}}`,
			want:    "may not match an empty string",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			configPath := filepath.Join(t.TempDir(), "policy.json")
			if err := os.WriteFile(configPath, []byte(tc.content), 0o600); err != nil {
				t.Fatal(err)
			}
			_, err := LoadConfig(configPath)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want substring %q", err, tc.want)
			}
		})
	}
}
