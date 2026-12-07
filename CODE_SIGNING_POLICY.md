# Code signing policy

**Current status: releases are not code-signed yet.** Each release lists the SHA-256 of its files in
`SHA256SUMS.txt`, and the engine (`engine/agent-template.ps1`) carries the publisher's own signature
(`agent-template.sig.json`), which installed agents check before they take an update.

We intend to apply to [SignPath Foundation](https://signpath.org) for free code signing of open-source software.
Once accepted, this page will state:

- Free code signing provided by SignPath.io, certificate by SignPath Foundation.
- Team roles (committers and reviewers, approvers).
- That every signed release is built by GitHub Actions from this repository and approved by hand.

## Team roles
| Role | Who |
|---|---|
| Committers and reviewers | [@ArunaTelshan](https://github.com/ArunaTelshan) |
| Approvers | [@ArunaTelshan](https://github.com/ArunaTelshan) |

## Privacy
See [PRIVACY.md](PRIVACY.md).
