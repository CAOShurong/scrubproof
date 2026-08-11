# Threat model

## Assets and trust boundary

The sensitive assets are the original selected files and environment values. They remain on the creator's machine. ScrubProof reads them only during `build`, holds sanitized content in process memory, and writes only the final ZIP plus a SHA-256 sidecar. It has no network code and does not execute commands.

The bundle recipient is outside the creator's trust boundary. The creator must decide whether the sanitized evidence is appropriate for that recipient. ScrubProof assists that review; it cannot make the decision.

## Security goals

- Collect only regular files and exact environment names declared by the policy.
- Avoid recursive discovery, implicit environment dumps, symlink following, command execution, and upload.
- Bound individual and total input sizes.
- Reject binary/non-UTF-8 input instead of copying opaque bytes.
- Remove built-in known credential forms, sensitive assignments, home-path user components, and enabled personal-data patterns.
- Avoid reversible or brute-forceable hashes in redaction placeholders.
- Avoid leaking source paths or original hashes in the shareable manifest.
- Make unexpected ZIP members, path traversal, duplicate names, content hash mismatches, malformed manifests, and known residual patterns fail verification.
- Write outputs atomically with restrictive requested permissions where the operating system honors them.

## In-scope adversarial and accidental cases

- A selected log contains a recognized API token, private key, credential-bearing URL, email, or user-home path.
- A policy accidentally points to a symlink, directory, binary file, duplicate destination, missing file, or oversized file.
- An archive is truncated, altered after creation, or receives an undeclared entry.
- A hostile ZIP attempts path traversal or decompression abuse during verification.
- A recipient wants to confirm the creator's declared inventory without extracting the ZIP.

## Non-goals and residual risks

1. **Unknown and contextual data.** Regex rules cannot recognize every credential, person's name, customer record, proprietary term, hostname, free-form conversation, or inference that combines harmless-looking fields. Manual review remains mandatory.
2. **Authenticity.** The manifest and `.sha256` sidecar detect accidental changes but are not signed. A party that replaces the archive and sidecar can create a new consistent pair.
3. **Compromised host or binary.** ScrubProof does not protect original data from malware, a hostile administrator, debugger, memory capture, or a modified executable.
4. **Concurrent source mutation.** ScrubProof checks file identity and size boundaries, but a process may change bytes in place during the read. The sanitized hash describes what entered the archive, not a stable external original.
5. **File names and selected variable names.** Logical archive paths and environment-variable names are visible in the manifest and may themselves reveal project vocabulary. Choose neutral `as` paths and review the manifest.
6. **Custom-rule re-verification.** Custom regex text is intentionally omitted from the shareable manifest because a pattern may encode organization-specific vocabulary. The creator runs it during build; a receiver can verify its declared count but cannot rerun that custom regex from the archive alone.
7. **IP-address tradeoff.** IPv4-like redaction is off by default because network addresses often carry the diagnosis. Enabling it uses a broad syntactic rule and can over-redact invalid or harmless version-like strings.
8. **Encrypted or compressed evidence.** Opaque/binary files are rejected rather than inspected. Decompress and deliberately select text before building.

## Safer operating procedure

1. Work from the smallest useful logs and configuration excerpts.
2. Run `plan` and challenge every selected path and environment name.
3. Add project-specific patterns for identifiers that built-in rules cannot know.
4. Build to a new output name.
5. Inspect `REVIEW.md`, the manifest, and every `evidence/` file locally.
6. Run `verify` with the sidecar.
7. Share through a channel appropriate for the remaining sensitivity; use an external signature or authenticated channel if origin matters.
8. Rotate a credential if you suspect it was exposed. Redaction after exposure does not undo the exposure.
