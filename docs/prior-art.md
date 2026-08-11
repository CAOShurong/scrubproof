# Prior-art review and scope decision

This review was last refreshed on 2026-08-12. It records the evidence used to choose ScrubProof's scope; it is not a claim that the listed projects are defective or unchanged forever.

## Candidates considered

| Existing approach | What it does well | Why it does not close this scope |
| --- | --- | --- |
| [Replicated Troubleshoot](https://github.com/replicatedhq/troubleshoot) (Apache-2.0) | Maintained Go framework for collectors, analyzers, and redactors with signed/SBOM release practices. | Its declared product boundary is Kubernetes application preflights and support bundles. Reusing it would retain Kubernetes concepts and a much larger dependency/collector surface for a general desktop/server text bundle. |
| [sos](https://github.com/sosreport/sos) (GPL-2.0) | Long-running, actively maintained collection framework with a large plugin catalog and cleaning workflow. | It targets Linux distributions and other Unix-like systems rather than one portable Windows/macOS/Linux policy. Its broad system collection model is also intentionally different from explicit, minimal file selection. |
| [Jenkins Support Core](https://plugins.jenkins.io/support-core/) | Product-aware support collection, stop-word redaction, and documented anonymization limits. | It is Jenkins-specific. Its documentation explicitly lists reports that require manual review and historical support-bundle data exposures, supporting the need for an inventory/review boundary rather than a universal “safe” label. |
| [Gitleaks](https://github.com/gitleaks/gitleaks) (MIT) | Mature, maintained secret detection for repositories, directories, files, and stdin, with a large rule set. | It detects and reports secrets; it does not define which diagnostic evidence may be collected, construct a closed support archive, or provide ScrubProof's manifest/verification contract. Shipping it as a subprocess would add installation and versioning friction. Importing its complete engine would greatly expand this first release. |
| [LogShield](https://github.com/hexg1/logshield-cli) (MIT) | Local text/log sanitization with secret and PII patterns. | It focuses on sanitizing a stream or file, not an explicit multi-file archive inventory with receiver-side membership and hash checks. At review time it had no GitHub Release and only a short activity history. |
| [Failpack](https://github.com/lavenzaP/failpack) (MIT) | Runs a failing command, preserves exit behavior, captures a small Git snapshot, and redacts a Markdown report across three operating systems. | Command execution and command-centric reports are its core. ScrubProof deliberately executes nothing and packages user-selected existing evidence for product-neutral support collaboration. |
| [IssueGuard](https://arxiv.org/abs/2602.08072) | Pre-submission issue-text detection with a contextual model and browser/CLI integrations; the paper reports a real evaluation. | It addresses text typed into GitHub/GitLab, requires a model/backend in its described architecture, and does not build or verify a multi-file offline support archive. |
| Product support bundles, e.g. [Appian](https://docs.appian.com/suite/help/25.1/support-bundle.html) | Product-specific collectors know which logs and configuration matter. | Appian's own documentation warns that automatic redaction can miss sensitive information and tells users to review generated bundles. A generic tool cannot replace product knowledge, but it can make collection and review explicit and machine-checkable. |

## Decision

The useful unfilled combination is not “another secret scanner.” It is a small, product-neutral envelope around deliberately chosen evidence:

1. preview the exact file paths and environment names;
2. accept only bounded UTF-8 text and safe logical paths;
3. redact common patterns locally with stable, non-hashed placeholders;
4. disclose every resulting entry, hash, and rule count;
5. reject undeclared or structurally unsafe archive content at verification time.

The implementation uses only the Go standard library. This is a deliberate tradeoff: minimal installation and auditable bundle mechanics now, fewer credential formats than mature dedicated scanners. A future detector integration should be optional and version-pinned, preserve offline operation, and expose its exact rules/version in the manifest.
