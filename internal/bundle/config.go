package bundle

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

const (
	SchemaVersion        = 1
	defaultMaxFileBytes  = int64(10 * 1024 * 1024)
	defaultMaxTotalBytes = int64(50 * 1024 * 1024)
	maxConfigBytes       = int64(1024 * 1024)
)

var envNamePattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

type Config struct {
	SchemaVersion int             `json:"schema_version"`
	Bundle        BundleConfig    `json:"bundle"`
	Files         []FileSpec      `json:"files,omitempty"`
	Environment   []string        `json:"environment,omitempty"`
	System        bool            `json:"system,omitempty"`
	Redaction     RedactionConfig `json:"redaction,omitempty"`
	configDir     string
}

type BundleConfig struct {
	Name          string `json:"name"`
	MaxFileBytes  int64  `json:"max_file_bytes,omitempty"`
	MaxTotalBytes int64  `json:"max_total_bytes,omitempty"`
}

type FileSpec struct {
	Source string `json:"source"`
	As     string `json:"as"`
}

type RedactionConfig struct {
	Emails      *bool        `json:"emails,omitempty"`
	IPAddresses bool         `json:"ip_addresses,omitempty"`
	Custom      []CustomRule `json:"custom,omitempty"`
}

type CustomRule struct {
	ID      string `json:"id"`
	Pattern string `json:"pattern"`
}

func LoadConfig(configPath string) (Config, error) {
	f, err := os.Open(configPath)
	if err != nil {
		return Config{}, fmt.Errorf("open config: %w", err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return Config{}, fmt.Errorf("inspect config: %w", err)
	}
	if info.Size() > maxConfigBytes {
		return Config{}, fmt.Errorf("config exceeds %d bytes", maxConfigBytes)
	}

	decoder := json.NewDecoder(io.LimitReader(f, maxConfigBytes+1))
	decoder.DisallowUnknownFields()
	var cfg Config
	if err := decoder.Decode(&cfg); err != nil {
		return Config{}, fmt.Errorf("decode config: %w", err)
	}
	if err := ensureJSONEOF(decoder); err != nil {
		return Config{}, err
	}
	abs, err := filepath.Abs(configPath)
	if err != nil {
		return Config{}, fmt.Errorf("resolve config path: %w", err)
	}
	cfg.configDir = filepath.Dir(abs)
	if cfg.Bundle.MaxFileBytes == 0 {
		cfg.Bundle.MaxFileBytes = defaultMaxFileBytes
	}
	if cfg.Bundle.MaxTotalBytes == 0 {
		cfg.Bundle.MaxTotalBytes = defaultMaxTotalBytes
	}
	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

func ensureJSONEOF(decoder *json.Decoder) error {
	var extra any
	if err := decoder.Decode(&extra); err == nil {
		return errors.New("decode config: multiple JSON values are not allowed")
	} else if !errors.Is(err, io.EOF) {
		return fmt.Errorf("decode config: %w", err)
	}
	return nil
}

func (cfg Config) Validate() error {
	if cfg.SchemaVersion != SchemaVersion {
		return fmt.Errorf("schema_version must be %d", SchemaVersion)
	}
	if strings.TrimSpace(cfg.Bundle.Name) == "" {
		return errors.New("bundle.name is required")
	}
	if len(cfg.Bundle.Name) > 128 || containsControl(cfg.Bundle.Name) {
		return errors.New("bundle.name must be a single printable line of at most 128 bytes")
	}
	if cfg.Bundle.MaxFileBytes <= 0 || cfg.Bundle.MaxTotalBytes <= 0 {
		return errors.New("bundle size limits must be positive")
	}
	if cfg.Bundle.MaxFileBytes > cfg.Bundle.MaxTotalBytes {
		return errors.New("bundle.max_file_bytes cannot exceed bundle.max_total_bytes")
	}
	if len(cfg.Files) == 0 && len(cfg.Environment) == 0 && !cfg.System {
		return errors.New("policy must select at least one file, environment variable, or system metadata")
	}

	destinations := make(map[string]struct{}, len(cfg.Files)+2)
	for i, file := range cfg.Files {
		if strings.TrimSpace(file.Source) == "" {
			return fmt.Errorf("files[%d].source is required", i)
		}
		if containsControl(file.Source) {
			return fmt.Errorf("files[%d].source contains control characters", i)
		}
		if err := validateLogicalPath(file.As); err != nil {
			return fmt.Errorf("files[%d].as: %w", i, err)
		}
		destination := "evidence/" + file.As
		if _, exists := destinations[destination]; exists {
			return fmt.Errorf("duplicate archive destination %q", destination)
		}
		destinations[destination] = struct{}{}
	}
	if len(cfg.Environment) > 0 {
		destinations["evidence/environment.json"] = struct{}{}
	}
	if cfg.System {
		if _, exists := destinations["evidence/system.json"]; exists {
			return errors.New("file destination conflicts with system metadata: evidence/system.json")
		}
	}

	envs := make(map[string]struct{}, len(cfg.Environment))
	for _, name := range cfg.Environment {
		if !envNamePattern.MatchString(name) {
			return fmt.Errorf("invalid environment variable name %q", name)
		}
		if _, exists := envs[name]; exists {
			return fmt.Errorf("duplicate environment variable %q", name)
		}
		envs[name] = struct{}{}
	}

	ruleIDs := map[string]struct{}{}
	for i, rule := range cfg.Redaction.Custom {
		if !envNamePattern.MatchString(rule.ID) {
			return fmt.Errorf("redaction.custom[%d].id must contain only letters, digits, and underscores and may not begin with a digit", i)
		}
		if _, exists := ruleIDs[rule.ID]; exists {
			return fmt.Errorf("duplicate custom rule id %q", rule.ID)
		}
		ruleIDs[rule.ID] = struct{}{}
		if rule.Pattern == "" {
			return fmt.Errorf("redaction.custom[%d].pattern is required", i)
		}
		compiled, err := regexp.Compile(rule.Pattern)
		if err != nil {
			return fmt.Errorf("redaction.custom[%d].pattern: %w", i, err)
		}
		if compiled.MatchString("") {
			return fmt.Errorf("redaction.custom[%d].pattern may not match an empty string", i)
		}
	}
	return nil
}

func validateLogicalPath(value string) error {
	if value == "" {
		return errors.New("path is required")
	}
	if strings.Contains(value, `\`) {
		return errors.New("use forward slashes in archive paths")
	}
	if strings.Contains(value, ":") || strings.HasPrefix(value, "/") {
		return errors.New("absolute or drive-qualified paths are not allowed")
	}
	if path.Clean(value) != value || value == "." || strings.HasPrefix(value, "../") {
		return errors.New("path traversal or non-canonical segments are not allowed")
	}
	if !fs.ValidPath(value) {
		return errors.New("path is not a valid portable archive path")
	}
	if value == "environment.json" || value == "system.json" {
		return errors.New("path is reserved for generated evidence")
	}
	return nil
}

func containsControl(value string) bool {
	for _, r := range value {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

func (cfg Config) resolveSource(source string) string {
	if filepath.IsAbs(source) {
		return filepath.Clean(source)
	}
	return filepath.Join(cfg.configDir, filepath.FromSlash(source))
}

func (cfg Config) redactEmails() bool {
	return cfg.Redaction.Emails == nil || *cfg.Redaction.Emails
}

func sortedEnvironment(names []string) []string {
	result := append([]string(nil), names...)
	sort.Strings(result)
	return result
}
