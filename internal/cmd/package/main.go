package main

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

type target struct {
	os   string
	arch string
}

type archiveFile struct {
	name string
	path string
	mode os.FileMode
}

func main() {
	version := flag.String("version", "", "release version without a leading v")
	output := flag.String("output", "dist", "archive output directory")
	flag.Parse()
	if *version == "" || flag.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "usage: go run ./internal/cmd/package --version VERSION [--output DIR]")
		os.Exit(2)
	}
	if err := run(*version, *output); err != nil {
		fmt.Fprintf(os.Stderr, "package: %v\n", err)
		os.Exit(1)
	}
}

func run(version, output string) error {
	if _, err := os.Stat("go.mod"); err != nil {
		return errors.New("run from the repository root")
	}
	if err := os.MkdirAll(output, 0o755); err != nil {
		return fmt.Errorf("create output directory: %w", err)
	}
	targets := []target{
		{os: "linux", arch: "amd64"},
		{os: "linux", arch: "arm64"},
		{os: "darwin", arch: "amd64"},
		{os: "darwin", arch: "arm64"},
		{os: "windows", arch: "amd64"},
		{os: "windows", arch: "arm64"},
	}
	for _, target := range targets {
		if err := buildTarget(version, output, target); err != nil {
			return err
		}
	}
	return nil
}

func buildTarget(version, output string, target target) error {
	stage, err := os.MkdirTemp("", "scrubproof-package-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(stage)

	binaryName := "scrubproof"
	archiveName := fmt.Sprintf("scrubproof_%s_%s_%s.tar.gz", version, target.os, target.arch)
	if target.os == "windows" {
		binaryName += ".exe"
		archiveName = fmt.Sprintf("scrubproof_%s_%s_%s.zip", version, target.os, target.arch)
	}
	archivePath := filepath.Join(output, archiveName)
	if _, err := os.Stat(archivePath); err == nil {
		return fmt.Errorf("refusing to overwrite %s", archivePath)
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}

	binaryPath := filepath.Join(stage, binaryName)
	ldflags := "-s -w -X github.com/CAOShurong/scrubproof/internal/version.Version=" + version
	cmd := exec.Command("go", "build", "-trimpath", "-buildvcs=false", "-ldflags", ldflags, "-o", binaryPath, "./cmd/scrubproof")
	cmd.Env = withEnv(os.Environ(), map[string]string{
		"CGO_ENABLED": "0",
		"GOOS":        target.os,
		"GOARCH":      target.arch,
	})
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("build %s/%s: %w", target.os, target.arch, err)
	}
	files := []archiveFile{
		{name: binaryName, path: binaryPath, mode: 0o755},
		{name: "README.md", path: "README.md", mode: 0o644},
		{name: "LICENSE", path: "LICENSE", mode: 0o644},
	}
	if target.os == "windows" {
		return writeZIP(archivePath, files)
	}
	return writeTarGz(archivePath, files)
}

func writeZIP(output string, files []archiveFile) error {
	f, err := os.OpenFile(output, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	failed := true
	defer func() {
		f.Close()
		if failed {
			_ = os.Remove(output)
		}
	}()
	zw := zip.NewWriter(f)
	for _, file := range files {
		data, err := os.ReadFile(file.path)
		if err != nil {
			return err
		}
		header := &zip.FileHeader{Name: file.name, Method: zip.Deflate}
		header.SetMode(file.mode)
		header.SetModTime(time.Date(1980, 1, 1, 0, 0, 0, 0, time.UTC))
		w, err := zw.CreateHeader(header)
		if err != nil {
			return err
		}
		if _, err := w.Write(data); err != nil {
			return err
		}
	}
	if err := zw.Close(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	failed = false
	return nil
}

func writeTarGz(output string, files []archiveFile) error {
	f, err := os.OpenFile(output, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	failed := true
	defer func() {
		f.Close()
		if failed {
			_ = os.Remove(output)
		}
	}()
	gw := gzip.NewWriter(f)
	gw.Header.ModTime = time.Unix(0, 0).UTC()
	gw.Header.OS = 255
	tw := tar.NewWriter(gw)
	for _, file := range files {
		info, err := os.Stat(file.path)
		if err != nil {
			return err
		}
		header := &tar.Header{
			Name:    file.name,
			Mode:    int64(file.mode.Perm()),
			Size:    info.Size(),
			ModTime: time.Unix(0, 0).UTC(),
		}
		if err := tw.WriteHeader(header); err != nil {
			return err
		}
		in, err := os.Open(file.path)
		if err != nil {
			return err
		}
		_, copyErr := io.Copy(tw, in)
		closeErr := in.Close()
		if copyErr != nil {
			return copyErr
		}
		if closeErr != nil {
			return closeErr
		}
	}
	if err := tw.Close(); err != nil {
		return err
	}
	if err := gw.Close(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	failed = false
	return nil
}

func withEnv(existing []string, replacements map[string]string) []string {
	result := make([]string, 0, len(existing)+len(replacements))
	for _, item := range existing {
		key, _, found := strings.Cut(item, "=")
		if found {
			if _, replace := replacements[strings.ToUpper(key)]; replace {
				continue
			}
		}
		result = append(result, item)
	}
	for key, value := range replacements {
		result = append(result, key+"="+value)
	}
	return result
}
