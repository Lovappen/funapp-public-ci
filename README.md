# Ephemeral Isolated CI Runner (`funapp-public-ci`)

Zero-source-storage, zero-GitHub-credential, redacted-stdout build orchestration repository for mobile (Flutter Android/iOS) and desktop (Electron macOS/Windows) release pipelines.

## Security Architecture

1. **Zero Source Code & Zero Long-Lived GitHub Credentials in Public Repo**
   - This repository contains **only** generic orchestration scripts and workflow definitions.
   - No private source code, SSH private keys, Deploy Keys, or GitHub Personal Access Tokens (`GH_TOKEN` / `GIT_SSH_KEY`) are stored in repository or environment secrets.
   - Before each build, the local `dispatch.py` CLI uses the operator's local GitHub session to generate **5-minute pre-signed tarball/asset URLs** (or an AES-256 encrypted private COS snapshot) covering the main source repository, all private Git plugin dependencies, binary release archives, and encrypted Match signing profiles.
   - All URLs and build parameters are compressed and sealed inside an authenticated **Encrypt-then-MAC (`PBKDF2-HMAC-SHA256` + `AES-256-CBC` + `HMAC-SHA256`)** envelope (`payload_enc`) keyed by `DISPATCH_PAYLOAD_KEY`, rendering `workflow_dispatch` inputs opaque on public GitHub Actions endpoints.

2. **Strict Trigger & Execution Guardrails**
   - Triggered **exclusively** via `workflow_dispatch`.
   - Top-level `permissions: {}` (zero `GITHUB_TOKEN` permissions).
   - Hard fail-closed checks at both job `if:` and runtime shell guard:
     - `github.event_name == 'workflow_dispatch'`
     - `github.ref == 'refs/heads/main'`
     - `github.event.repository.fork == false`
     - `runner.debug == ''` (blocks `ACTIONS_STEP_DEBUG` / `ACTIONS_RUNNER_DEBUG`)

3. **Protected Environment & Ephemeral COS STS Credentials**
   - All signing and distribution secrets are bound to the **`production-signing`** GitHub Protected Environment (`main` branch restriction + Required Reviewers).
   - `dispatch.py --issue-cos-sts` locally mints short-lived (e.g., `3600s`) least-privilege Tencent Cloud COS STS credentials (`GetFederationToken`) scoped strictly to artifact and `ci-logs/` prefixes, eliminating the need for long-lived `COS_SECRET_ID` / `COS_SECRET_KEY` secrets in GitHub.

4. **Total Log Redaction & Zero Public Artifacts**
   - `scripts/run_isolated.sh` redirects 100% of `fastlane`, `gradle`, `xcodebuild`, `npm`, `electron-builder`, `notarytool`, and `coscli` stdout/stderr to `$RUNNER_TEMP/private.log` (`0600`).
   - Public GitHub Actions console output prints **only** validated stage identifiers, elapsed seconds, and exit codes.
   - On completion or failure (`if: always()`), `scripts/upload_cos.py` compresses `$RUNNER_TEMP/private.log` and uploads it directly to private COS (`ci-logs/.../*.log.gz`).
   - `actions/upload-artifact`, `actions/cache`, and public GitHub Releases are **strictly prohibited**; signed binaries push directly from `$RUNNER_TEMP` to private COS / TestFlight / Google Play / Pgyer.

5. **Post-Job Total Sanitization (`if: always()`)**
   - Every job destroys temporary macOS Keychains, Provisioning Profiles, `$RUNNER_TEMP`, `~/.cos.yaml`, `meta.jks`, `~/.ssh`, `~/.pub-cache/git`, and `$GITHUB_WORKSPACE`.

## Repository Layout

- `.github/workflows/build-funapp.yml` — Isolated mobile Flutter (Android + iOS) workflow
- `.github/workflows/build-syncdo.yml` — Isolated desktop Electron (macOS + Windows) workflow
- `dispatch.py` — Local manifest builder, 5-min URL presigner, COS STS issuer, and encrypted dispatcher
- `fetch_private_log.py` — Local helper to locate, download, decompress, and filter `private.log.gz` from private COS by `run_id`
- `policies/cam-release-dispatcher-policy.template.json` — Parameterized Tencent Cloud CAM v2.0 least-privilege sub-account policy template
- `scripts/render_cam_policy.py` — Local renderer producing ready-to-bind CAM JSON policies (`dispatcher` & `log-reader` modes)
- `scripts/run_isolated.sh` — Stage wrapper enforcing `set +x` and `$RUNNER_TEMP/private.log` redirection
- `scripts/crypto_envelope.py` — Zero-dependency Encrypt-then-MAC (`AES-256-CBC` + `HMAC-SHA256`) envelope
- `scripts/hydrate_workspace.py` — Runner-side workspace unpacker & local `path:` dependency rewriter
- `scripts/upload_cos.py` — Zero-dependency Tencent Cloud COS V5 uploader (single + multipart + STS)
- `scripts/coscli` — Pure-Python `coscli` shim (`cp`, `ls`, `rm`) supporting STS `sessiontoken`
- `check_no_leaks.py` — Pre-push static scanner (salted SHA-256 business-ID blocklist + secret regexes + workflow AST checks)
- `.githooks/pre-push` — Mandatory Git pre-push hook invoking `check_no_leaks.py`

## Pre-Push Audit & Local Usage

Enable the mandatory Git pre-push hook once after cloning:

```bash
git config core.hooksPath .githooks
python3 check_no_leaks.py
```

Render the least-privilege Tencent Cloud CAM sub-account policy locally (outside repo):

```bash
python3 scripts/render_cam_policy.py \
  --bucket <bucket-name-with-appid> \
  --region ap-guangzhou \
  --source-dir /path/to/private/mobile-repo \
  --out /tmp/cam-dispatcher-policy.json
```

Dry-run local dependency & payload verification (offline, zero network calls):

```bash
python3 dispatch.py \
  --project funapp \
  --source-dir /path/to/private/mobile-repo \
  --platform ios \
  --lane <fastlane_lane> \
  --dry-run
```

Trigger a live isolated build with 5-minute pre-signed URLs and short-lived COS STS credentials:

```bash
export DISPATCH_PAYLOAD_KEY="<shared-32-byte-secret>"
export PUBLIC_CI_REPO="<org>/funapp-public-ci"

# Mobile (Android / iOS)
python3 dispatch.py \
  --project funapp \
  --source-dir /path/to/private/mobile-repo \
  --platform ios \
  --lane <fastlane_lane> \
  --issue-cos-sts

# Desktop (macOS / Windows)
python3 dispatch.py \
  --project syncdo \
  --source-dir /path/to/private/desktop-repo \
  --platform all \
  --issue-cos-sts
```

When Required Reviewer approval may take longer than 5 minutes, switch `--source-mode cos-snapshot` (`--presign-ttl 3600`) to stage a one-time AES-256 encrypted source bundle in private COS.

## Inspecting Redacted Private Build Logs

Fetch and decompress `private.log.gz` directly from private COS (reads `COS_*` env vars or `~/.cos.yaml`):

```bash
# View full private log for a specific GitHub Actions run_id
python3 fetch_private_log.py 12345678901

# Auto-fetch the latest run in PUBLIC_CI_REPO, showing only the execute_build stage
python3 fetch_private_log.py --latest --stage execute_build

# Filter error lines with context and save 0600 decompressed logs under /tmp/ci-private-logs/<run_id>/
python3 fetch_private_log.py 12345678901 --grep "ERROR|Exception|failed" -C 4 --save
```
