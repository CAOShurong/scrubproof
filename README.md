# ScrubProof

Build a support bundle you can inspect before you share it—and that someone else can verify without extracting it.

ScrubProof is a small, offline CLI for logs, text configuration, selected environment variables, and minimal runtime metadata. It only collects what a JSON policy names. It redacts known credential and personal-data patterns, writes a human review sheet plus a machine-readable manifest, and rejects archives with undeclared files, unsafe paths, hash mismatches, or known residual patterns.

It does **not** claim to make arbitrary data safe. Pattern matching can miss an unfamiliar secret, a customer name, proprietary text, or any detail whose sensitivity depends on context. Read [`REVIEW.md`](#what-the-bundle-contains) and the evidence before sharing.

## Why this exists

Diagnostic archives are useful because they combine the evidence needed to reproduce a failure. They are risky for the same reason. Existing tools tend to be tied to a product or platform, while general redactors usually process one text stream and do not disclose the final archive inventory.

ScrubProof combines four narrower guarantees:

1. **Explicit collection.** No directory crawling, shell commands, process lists, or automatic environment dump.
2. **Reviewable changes.** Stable placeholders preserve repeated-value correlation, and the manifest records each rule's count per file.
3. **Closed archive membership.** Every evidence file is declared and hashed; extra entries make verification fail.
4. **Offline verification.** `scrubproof verify` checks the optional sidecar checksum, ZIP path safety, manifest consistency, content hashes, UTF-8 text policy, and built-in residual patterns.

See [prior-art research](docs/prior-art.md) for the decision to build this focused workflow rather than wrap a Kubernetes/Linux collector or a stream-only redactor.

## Quick start

Download the archive for Windows, macOS, or Linux from [GitHub Releases](https://github.com/CAOShurong/scrubproof/releases). Verify it against `checksums.txt`, extract it, then:

```console
$ scrubproof init
Created scrubproof.json. Edit the explicit collection list, then run `scrubproof plan --config scrubproof.json`.

$ scrubproof plan --config scrubproof.json
Plan for "my-app-support" (metadata only; file contents not read):
  ...

$ scrubproof build --config scrubproof.json --output support.zip
Built support.zip
...

$ scrubproof verify support.zip
Verified "my-app-support": ...
```

`plan` reads file metadata and environment-variable presence, not selected file contents or environment values. `build` reads the selected values locally and makes no network calls.

To build from source with Go 1.26 or newer:

```console
go build -trimpath -o scrubproof ./cmd/scrubproof
```

There are no third-party runtime or Go module dependencies.

## Policy format

Paths in `source` are resolved relative to the policy file. `as` is the portable path inside `evidence/` in the ZIP.

The machine-readable schema is [`docs/policy-v1.schema.json`](docs/policy-v1.schema.json).

```json
{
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
```

Defaults are 10 MiB per file and 50 MiB total. Email redaction is on by default. IP-address redaction is opt-in because addresses are often essential debugging evidence. Custom patterns use Go's RE2-style regular expressions, which do not allow exponential backtracking.

Files must be regular UTF-8 text without NUL bytes. Symlinks, directories, binary files, duplicate destinations, path traversal, missing files, and size-limit violations fail closed. Missing selected environment variables are represented as `<UNSET>`.

## Built-in redaction

The v1 rules cover:

- private-key blocks;
- GitHub, AWS, Slack, Stripe, common `sk-`/`AIza` API keys, JWTs, and bearer tokens;
- credentials embedded in HTTP(S) URLs;
- values assigned to names such as `password`, `secret`, `token`, and `api_key`;
- Windows, Linux, and macOS user-home path prefixes;
- email addresses by default;
- IPv4-like strings when explicitly enabled;
- project-specific RE2 patterns from the policy.

Repeated matches for the same rule receive the same placeholder within one build, such as `[REDACTED:email:1]`. Placeholders are not reversible and do not contain a hash of the removed value.

## What the bundle contains

Every ZIP contains only:

- `evidence/...`: sanitized selected text and generated opt-in metadata;
- `REVIEW.md`: the exact inventory, hashes, sizes, redaction counts, and warning to review;
- `scrubproof-manifest.json`: the same facts in a versioned machine-readable form.

`build` also writes `<bundle>.sha256` beside the ZIP. Keep or send that sidecar when you want `verify` to catch accidental changes to the whole archive. The sidecar is not a digital signature: anyone who can replace both files can create a new matching pair.

The manifest intentionally contains archive paths, selected environment-variable names, rule IDs, counts, and sanitized hashes. It does not contain source filesystem paths, original hashes, original secret values, or custom regular-expression text.

## Verification semantics

Successful verification means the archive is internally consistent with its manifest, satisfies the v1 structural policy, and has no matches for the built-in rules declared in that manifest. If a sidecar is supplied or found automatically, the complete ZIP also matches that checksum.

Successful verification does **not** authenticate who created the archive and does not prove the absence of unknown or contextual sensitive data. A malicious party can alter a ZIP, manifest, and sidecar together. Use a trusted transfer channel or an external signature when authenticity matters. See the complete [threat model](docs/threat-model.md).

## Commands and exit behavior

```text
scrubproof init [--output scrubproof.json]
scrubproof plan [--config scrubproof.json] [--json]
scrubproof build [--config scrubproof.json] [--output support.zip]
scrubproof verify [--checksum support.zip.sha256] support.zip
scrubproof version
```

Exit code `0` is success, `1` is an operational or policy failure, and `2` is invalid CLI usage. `init` and `build` refuse to overwrite existing files.

## Project status and limits

ScrubProof is an early `v0.1.x` tool with a versioned manifest schema. It is intended for deliberately selected text evidence, not full-disk discovery, malware analysis, memory dumps, packet captures, images, databases, or unattended upload. It never executes diagnostic commands and never uploads a bundle.

No independent adoption, security audit, or measured secret-detection recall is claimed. The test suite covers known fixtures and structural failure paths, not every secret format.

## Feedback and security

- For reproducible bugs and feature proposals, [open an issue](https://github.com/CAOShurong/scrubproof/issues/new/choose) without attaching private logs or a real support bundle.
- For usage questions, read [SUPPORT.md](SUPPORT.md).
- For a vulnerability or suspected redaction bypass, follow [SECURITY.md](SECURITY.md) and do not publish the sensitive sample.
- Contributions are welcome under [CONTRIBUTING.md](CONTRIBUTING.md).

## License

[MIT](LICENSE)
