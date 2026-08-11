# Contributing

Bug reports, rule proposals, documentation fixes, and focused code changes are welcome.

## Workflow

1. Open or choose an issue that states the observable problem and acceptance checks.
2. Create a focused branch such as `codex/short-description` or `contrib/short-description`.
3. Keep collection explicit and offline. New automatic collectors, command execution, upload, telemetry, or binary passthrough require a threat-model update and separate design discussion.
4. Add success and failure-path tests. Use only synthetic secrets and identities.
5. Run:

   ```console
   gofmt -w .
   go vet ./...
   go test ./...
   go test -race ./...
   go build -trimpath ./cmd/scrubproof
   ```

6. Open a pull request that links the issue, explains privacy/security effects, and lists the checks actually run.

## Dependencies

ScrubProof intentionally has no third-party Go module dependencies. A proposed dependency must show a maintained, license-compatible component that materially improves detection or safety, plus its update, supply-chain, binary-size, and offline-use consequences.

## Redaction rules

A new built-in rule needs positive fixtures, common false-positive fixtures, a stable rule ID, documentation, and an explanation of why it should be enabled by default or opt-in. Never commit a real active credential, even to a test fixture.
