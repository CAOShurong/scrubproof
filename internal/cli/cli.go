package cli

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/CAOShurong/scrubproof/internal/bundle"
	"github.com/CAOShurong/scrubproof/internal/version"
)

const exampleConfig = `{
  "schema_version": 1,
  "bundle": {
    "name": "my-app-support",
    "max_file_bytes": 10485760,
    "max_total_bytes": 52428800
  },
  "files": [
    {"source": "logs/app.log", "as": "logs/app.log"},
    {"source": "config/app.json", "as": "config/app.json"}
  ],
  "environment": ["APP_MODE"],
  "system": true,
  "redaction": {
    "emails": true,
    "ip_addresses": false,
    "custom": [
      {"id": "customer_id", "pattern": "CUST-[0-9]{6}"}
    ]
  }
}
`

func Run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printHelp(stderr)
		return 2
	}
	var err error
	switch args[0] {
	case "help", "-h", "--help":
		printHelp(stdout)
		return 0
	case "version", "--version":
		fmt.Fprintln(stdout, version.Version)
		return 0
	case "init":
		err = runInit(args[1:], stdout)
	case "plan":
		err = runPlan(args[1:], stdout)
	case "build":
		err = runBuild(args[1:], stdout)
	case "verify":
		err = runVerify(args[1:], stdout)
	default:
		fmt.Fprintf(stderr, "unknown command %q\n\n", args[0])
		printHelp(stderr)
		return 2
	}
	if err != nil {
		fmt.Fprintf(stderr, "scrubproof: %v\n", err)
		return 1
	}
	return 0
}

func runInit(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	output := fs.String("output", "scrubproof.json", "configuration file to create")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("init accepts no positional arguments")
	}
	f, err := os.OpenFile(*output, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("create config: %w", err)
	}
	if _, err := io.WriteString(f, exampleConfig); err != nil {
		f.Close()
		return fmt.Errorf("write config: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close config: %w", err)
	}
	fmt.Fprintf(stdout, "Created %s. Edit the explicit collection list, then run `scrubproof plan --config %s`.\n", *output, *output)
	return nil
}

func runPlan(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("plan", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	configPath := fs.String("config", "scrubproof.json", "JSON collection policy")
	jsonOutput := fs.Bool("json", false, "print machine-readable JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("plan accepts no positional arguments")
	}
	cfg, err := bundle.LoadConfig(*configPath)
	if err != nil {
		return err
	}
	plan, err := bundle.Plan(cfg)
	if err != nil {
		return err
	}
	if *jsonOutput {
		encoder := json.NewEncoder(stdout)
		encoder.SetIndent("", "  ")
		return encoder.Encode(plan)
	}
	fmt.Fprintf(stdout, "Plan for %q (metadata only; file contents not read):\n", plan.BundleName)
	for _, entry := range plan.Entries {
		state := "present"
		if !entry.Present {
			state = "unset"
		}
		if entry.Kind == "file" {
			fmt.Fprintf(stdout, "  file  %s -> %s (%d bytes)\n", entry.Source, entry.Destination, entry.Bytes)
		} else {
			fmt.Fprintf(stdout, "  %-6s %s -> %s (%s)\n", entry.Kind, entry.Source, entry.Destination, state)
		}
	}
	fmt.Fprintf(stdout, "Selected file bytes: %d\n", plan.TotalBytes)
	return nil
}

func runBuild(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("build", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	configPath := fs.String("config", "scrubproof.json", "JSON collection policy")
	output := fs.String("output", "support.zip", "new ZIP archive to create")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("build accepts no positional arguments")
	}
	cfg, err := bundle.LoadConfig(*configPath)
	if err != nil {
		return err
	}
	result, err := bundle.Build(cfg, *output, version.Version, time.Now())
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "Built %s\n", result.ArchivePath)
	fmt.Fprintf(stdout, "SHA-256 %s\n", result.SHA256)
	fmt.Fprintf(stdout, "Checksum %s\n", result.ChecksumPath)
	fmt.Fprintf(stdout, "Included %d evidence files (%d bytes); applied %d redactions.\n", len(result.Manifest.Files), result.Manifest.TotalBytes, totalCounts(result.Manifest.Redactions))
	fmt.Fprintln(stdout, "Review REVIEW.md and every evidence file before sharing. Pattern matching cannot guarantee that all sensitive data was found.")
	return nil
}

func runVerify(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	checksum := fs.String("checksum", "", "optional SHA-256 sidecar (defaults to <bundle>.sha256 when present)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("verify requires exactly one bundle ZIP path")
	}
	report, err := bundle.Verify(fs.Arg(0), *checksum)
	if err != nil {
		return err
	}
	checksumState := "not supplied"
	if report.ChecksumChecked {
		checksumState = "matched"
	}
	fmt.Fprintf(stdout, "Verified %q: %d evidence files, %d bytes, %d recorded redactions; sidecar checksum %s.\n", report.BundleName, report.FilesChecked, report.BytesChecked, report.Redactions, checksumState)
	fmt.Fprintln(stdout, "Verification proves internal consistency against the supplied manifest/checksum and scans known patterns; it does not prove that unknown sensitive data is absent.")
	return nil
}

func totalCounts(counts map[string]int) int {
	keys := make([]string, 0, len(counts))
	for key := range counts {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	total := 0
	for _, key := range keys {
		total += counts[key]
	}
	return total
}

func printHelp(w io.Writer) {
	name := filepath.Base(os.Args[0])
	if strings.HasSuffix(strings.ToLower(name), ".test") {
		name = "scrubproof"
	}
	fmt.Fprintf(w, `%s builds reviewable, privacy-assisted support bundles without network access.

Usage:
  %s init [--output scrubproof.json]
  %s plan [--config scrubproof.json] [--json]
  %s build [--config scrubproof.json] [--output support.zip]
  %s verify [--checksum support.zip.sha256] support.zip
  %s version

`, name, name, name, name, name, name)
}
