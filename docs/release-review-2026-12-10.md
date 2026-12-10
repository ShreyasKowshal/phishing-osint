# Local release review — 2026-12-10

The local project passed the checks below. This review does not publish the
repository, create a release tag, deploy the application, or establish production
security/detection accuracy. The reviewed starting commit was `aa97964`; this
review's configuration/documentation cleanup is recorded separately in Git.

## Changes made during review

- Made the Python setup command preserve an existing `.env`, matching the Docker
  setup instructions. Clarified that dependencies must be installed before
  launching the demo.
- Added the optional localhost Docker host port to `.env.example`, with provider
  API-key values still blank.
- Extended Git exclusions to common `.db`/`.sqlite` files and their WAL/SHM
  sidecars, alongside the existing private `data/`, `tmp/`, and `.env` exclusions.
- Added explicit LF text handling and binary JPEG handling in `.gitattributes`.

## Verification results

| Check | Result |
| --- | --- |
| Windows offline regression suite | 285 passed |
| Linux container suite, external networking disabled | 285 passed |
| Installed dependency consistency | `pip check` passed |
| JavaScript syntax | Both dashboard scripts passed `node --check` |
| Workflow definition | Pinned actionlint passed |
| Compose definition | `docker compose config --quiet` passed |
| Runtime and test images | Both built successfully from the pinned base and constrained dependencies |
| Runtime identity and image contents | UID 10001; no baked-in `.env`, Git metadata, local environment, `tmp/` artifacts, or test suite |
| Runtime investigation/export | Keyless public-IP fixture completed as INCONCLUSIVE; JSON report matched saved evidence |
| Restart persistence | Complete saved job and report fingerprint survived restart unchanged |
| Research evidence preservation | All 52 frozen benchmark snapshots matched their saved jobs; all four original evaluation count sets were unchanged |
| Documentation references | All 17 existing local Markdown/image references resolved; new review link checked separately |
| Sample configuration and ignore rules | Blank sample keys; private configuration/data and common database paths excluded |
| Whitespace | `git diff --check` passed |

The suites emit one existing Starlette/httpx deprecation warning on each
platform. Temporary verification containers and volumes were removed. No live
provider investigations or fresh scans were needed for this review.

## Credential and dependency review

The tracked working tree and reachable Git history were checked for exact
matches to the four currently configured API-key values and selected common
token/private-key patterns. At the starting commit this covered 73 tracked files,
12 reachable commits, and 145 unique reachable blobs. No matches were found;
credential values were never printed or written into this report. This is a
bounded check, not proof that every possible historical credential format or
unreachable Git object is clean.

`pip-audit 2.10.1` queried the public PyPI advisory service for the complete
version-pinned dependency set: **29 packages, no skipped packages, and no known
vulnerabilities reported on the review date**. It ran in an isolated temporary
environment, without modifying the application's requirements or querying any
investigated URLs. Only package names/versions were submitted.

Audit outputs remain private under Git-ignored `tmp/`:

- `release-secret-audit-2026-12-10.json`
- `release-dependency-audit-2026-12-10.json`

The Python advisory audit does not cover the container operating-system packages,
unknown vulnerabilities, or application-level security. The tool's advisory
model is described by [PyPA pip-audit](https://github.com/pypa/pip-audit). To repeat
that dependency query in an isolated tool environment, use:

```powershell
python -m pip_audit -r constraints.txt --no-deps --disable-pip --progress-spinner off
```

`--no-deps` is used because `constraints.txt` already enumerates the complete
verified pinned runtime/test resolution; the audit does not resolve/install
application packages. The Windows-only marker is evaluated on the audit host.

## Handoff and remaining decisions

- GitHub pushing remains on hold. Hosted GitHub Actions has not run for these
  local commits; its actual result can be confirmed after a future authorized
  push. Workflow lint and equivalent local Windows/Linux checks passed.
- License selection remains open. The repository has no `LICENSE` file; none was
  added without the owner's choice.
- The application remains a localhost prototype. Public hosting would require
  authentication and operational controls beyond the existing bounded local
  workers and queue.
- Fresh URLScan submissions were not live-tested. Default lookup-only provider
  observations and the mocked submission tests have different verification scope.
- Research results remain reference-set measurements with explicit abstentions
  and source limitations. They do not justify a “100% phishing accuracy” claim.

For the working setup, see [setup and CI](setup-and-ci.md). For the presentation,
see [the demo](demo-guide.md), [architecture](architecture.md), and
[interview notes](interview-notes.md).
