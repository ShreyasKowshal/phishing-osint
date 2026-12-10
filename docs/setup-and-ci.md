# Repeatable setup and verification

Use Python 3.12 for the verified local environment, or Docker Desktop with Linux
containers and Compose v2.24+ for the container workflow. The existing Python
startup instructions remain in the README.

## Run with Docker

From the project root in PowerShell:

```powershell
# Create configuration only if it does not already exist.
if (-not (Test-Path -LiteralPath .env)) { Copy-Item .env.example .env }
# Add provider keys to .env when live intelligence is needed.
docker compose up --build --detach --wait
```

Open <http://127.0.0.1:8000>. With missing keys, sources report unavailable
evidence rather than invented results. Live investigations share targets with
providers and consume their quotas. Fresh scans remain disabled unless
explicitly selected in the application.

If port 8000 is occupied, select another localhost port before starting:

```powershell
$env:PHISHING_OSINT_PORT = "8001"
docker compose up --build --detach --wait
```

Open <http://127.0.0.1:8001>. The port variable controls the host port; the service
continues to listen on port 8000 inside the container. Do not run multiple server
processes against the same SQLite database.

Useful commands:

```powershell
docker compose ps
docker compose logs --tail 50 app
docker compose stop
docker compose start --wait
docker compose down
```

The `investigations` named volume holds container history and survives `down`.
The local Python workflow uses the project `data/` directory; the container has
its own history volume. Rebuilding an image does not refresh saved evidence.
Removing the history volume deletes that container history, so the routine stop
commands above preserve it.

## What is pinned and isolated

`constraints.txt` fixes the verified direct and transitive runtime/test versions.
`requirements.txt` includes it automatically, including when installed through
`requirements-dev.txt`. The base Python image and GitHub actions are pinned by
digest/commit. Updating these pins should include the same verification below;
they do not promise byte-for-byte identical artifacts across operating systems.

The Docker build context allows application code, dependency manifests, and
offline tests only. `.env`, Git metadata, local Python environments, raw source
feeds, databases, and reports are excluded. The runtime stage excludes the test
suite and test dependencies. Compose passes optional `.env` values at runtime;
it never bakes keys into the image. Avoid printing expanded Compose configuration
when keys are configured; `docker compose config --quiet` validates without
printing those values.

The service runs as UID/GID 10001, with a read-only root filesystem, dropped
capabilities, a writable history volume, and temporary storage. Its host port
binds to `127.0.0.1`. This remains a local application; containerization does not
add authentication or make it ready for public hosting.

## Local verification

```powershell
.\venv\Scripts\python.exe -m pip install -r requirements-dev.txt
.\venv\Scripts\python.exe -m pytest -q
.\venv\Scripts\python.exe -m pip check
node --check static/app.js
node --check static/correlation.js
docker compose config --quiet
docker build --target app --tag phishing-osint:local .
docker build --target test --tag phishing-osint:test .
docker run --rm --network none phishing-osint:test
```

The test image has its own dependencies and runs as the same unprivileged user.
`--network none` prevents external networking during Linux regression tests.
Tests also mock provider HTTP; no real credentials or scan submissions are used.
If Windows restricts the system pytest temp directory, supply `--basetemp` with a
new disposable directory under `tmp/`, as described in the README.

`scripts/container_smoke.py` is the repeatable runtime check used in CI. In a
keyless container with networking disabled, its `create` phase submits a public
IP-literal investigation, checks an INCONCLUSIVE result and matching JSON report,
and saves a baseline in the disposable data volume. After restarting the
container, `verify` checks the entire saved job and report fingerprint against
that baseline. It uses localhost HTTP only. Run it in a dedicated test container
and volume, not an analyst's working history. The CI workflow contains the exact
container creation, restart, verification, and scoped cleanup commands.

## GitHub Actions

`.github/workflows/ci.yml` runs on future pushes, pull requests, and manual
workflow dispatches after it is uploaded to GitHub. It requests read-only
repository access and does not need provider secrets.

- Windows and Ubuntu jobs install Python 3.12 dependencies, run the full offline
  suite, check installed dependency consistency, and parse the JavaScript.
- The container job validates the workflow using pinned actionlint, validates
  Compose, builds runtime/test images, runs Linux tests without networking,
  checks the unprivileged user, and verifies restart persistence.
- The workflow does not publish images, deploy the application, run live feed
  collection, or submit scans. Disposable CI containers/volumes are cleaned up
  explicitly by their test names.

Local verification can establish these checks work on this machine. A hosted
GitHub Actions run remains pending until a future authorized push; no successful
hosted run is claimed before then.

Verified locally on 2026-12-09: **279 tests passed on Windows and 279 in the
network-disabled Linux container**, using the constrained dependency set. Both
platforms emitted one existing Starlette/httpx deprecation warning. Runtime and
test images built successfully; workflow lint, Compose validation, localhost
startup, non-root operation, keyless investigation/export, and unchanged evidence
after restart passed. Temporary verification containers and volumes were removed.

References: [GitHub Python CI](https://docs.github.com/en/actions/tutorials/build-and-test-code/python),
[Docker build practices](https://docs.docker.com/build/building/best-practices/),
[Compose environment configuration](https://docs.docker.com/compose/how-tos/environment-variables/set-environment-variables/).
