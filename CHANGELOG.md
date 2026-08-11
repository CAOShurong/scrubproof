# Changelog

All notable changes are documented here. ScrubProof uses semantic versioning before and after `v1.0.0`, while pre-1.0 minor releases may change the CLI or manifest with explicit release notes.

## [Unreleased]

## [0.1.0] - 2026-08-12

- Add explicit JSON policies for files, environment names, system metadata, size limits, and redaction options.
- Add metadata-only `plan`, fail-closed `build`, and offline `verify` commands.
- Add built-in credential, assignment, home-path, email, optional IPv4, and custom RE2 redaction.
- Add stable non-hashed placeholders, per-file redaction counts, SHA-256 manifests, human review notes, and sidecar checksums.
- Reject symlinks, binary input, unsafe/duplicate archive paths, undeclared entries, size violations, malformed manifests, hash mismatches, and known residual patterns.
- Add Linux, Windows, and macOS CI plus six release archives, SPDX SBOM generation, checksums, and GitHub build provenance.

[Unreleased]: https://github.com/CAOShurong/scrubproof/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/CAOShurong/scrubproof/releases/tag/v0.1.0
