# Security policy

## Supported versions

Security fixes are provided for the newest published `v0.1.x` release. Before `v1.0.0`, manifest and CLI compatibility may change only with release notes and a schema/version change where required.

## Reporting a vulnerability

Use GitHub's **Report a vulnerability** form in the repository Security tab. Do not open a public issue for a redaction bypass, unsafe archive behavior, or a sample containing real private data.

Include the ScrubProof version, operating system, minimal reproduction, expected behavior, and whether real data may have been exposed. Replace real credentials and personal information with synthetic values. If the issue cannot be demonstrated without sensitive material, describe the pattern instead of attaching the material; the maintainer will arrange a safer next step if needed.

You should receive an acknowledgment within seven days. No bounty or guaranteed response time is offered.

## If a real secret was shared

Treat the credential as compromised: revoke or rotate it first, then remove or restrict the published artifact. ScrubProof cannot reverse an exposure that already occurred.
