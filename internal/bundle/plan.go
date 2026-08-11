package bundle

import (
	"fmt"
	"os"
	"sort"
)

type PlanEntry struct {
	Kind        string `json:"kind"`
	Source      string `json:"source"`
	Destination string `json:"destination"`
	Bytes       int64  `json:"bytes,omitempty"`
	Present     bool   `json:"present"`
}

type PlanResult struct {
	BundleName string      `json:"bundle_name"`
	Entries    []PlanEntry `json:"entries"`
	TotalBytes int64       `json:"total_bytes"`
}

func Plan(cfg Config) (PlanResult, error) {
	result := PlanResult{BundleName: cfg.Bundle.Name}
	for _, selected := range cfg.Files {
		source := cfg.resolveSource(selected.Source)
		info, err := os.Lstat(source)
		if err != nil {
			return PlanResult{}, fmt.Errorf("inspect %q: %w", selected.Source, err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return PlanResult{}, fmt.Errorf("refusing symlink input %q", selected.Source)
		}
		if !info.Mode().IsRegular() {
			return PlanResult{}, fmt.Errorf("input is not a regular file: %q", selected.Source)
		}
		if info.Size() > cfg.Bundle.MaxFileBytes {
			return PlanResult{}, fmt.Errorf("input %q is %d bytes, exceeding max_file_bytes %d", selected.Source, info.Size(), cfg.Bundle.MaxFileBytes)
		}
		result.TotalBytes += info.Size()
		result.Entries = append(result.Entries, PlanEntry{
			Kind:        "file",
			Source:      source,
			Destination: "evidence/" + selected.As,
			Bytes:       info.Size(),
			Present:     true,
		})
	}
	if result.TotalBytes > cfg.Bundle.MaxTotalBytes {
		return PlanResult{}, fmt.Errorf("selected files total %d bytes, exceeding max_total_bytes %d", result.TotalBytes, cfg.Bundle.MaxTotalBytes)
	}
	for _, name := range sortedEnvironment(cfg.Environment) {
		_, present := os.LookupEnv(name)
		result.Entries = append(result.Entries, PlanEntry{
			Kind:        "environment",
			Source:      name,
			Destination: "evidence/environment.json",
			Present:     present,
		})
	}
	if cfg.System {
		result.Entries = append(result.Entries, PlanEntry{
			Kind:        "system",
			Source:      "runtime.GOOS, runtime.GOARCH, runtime.Version",
			Destination: "evidence/system.json",
			Present:     true,
		})
	}
	sort.SliceStable(result.Entries, func(i, j int) bool {
		if result.Entries[i].Destination == result.Entries[j].Destination {
			return result.Entries[i].Source < result.Entries[j].Source
		}
		return result.Entries[i].Destination < result.Entries[j].Destination
	})
	return result, nil
}
