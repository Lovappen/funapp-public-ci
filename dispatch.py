#!/usr/bin/env python3
"""Zero-Credential Public CI Dispatcher (`dispatch.py`).

Generates 5-minute temporary GitHub API pre-signed tarball/asset URLs (or an
AES-256 encrypted COS snapshot) locally for the main repository, all private
Flutter Git plugin dependencies, binary release archives, and encrypted Match
profiles; optionally mints short-lived Tencent Cloud COS STS credentials; seals
everything inside an authenticated Encrypt-then-MAC envelope (`payload_enc`);
and triggers `workflow_dispatch` on the `main` branch of the public CI repo.

Zero long-lived GitHub SSH keys or PATs are ever stored in the public CI repo.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import hmac
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR / "scripts"))

from crypto_envelope import encrypt_file, seal_manifest  # noqa: E402
from upload_cos import CosHttpClient, generate_presigned_get_url  # noqa: E402


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001
        return None


_NO_REDIRECT_OPENER = urllib.request.build_opener(_NoRedirectHandler)


def _git_cmd(repo_dir: Path, *args: str) -> str:
    env = dict(
        os.environ,
        GIT_CONFIG_NOSYSTEM="1",
        GIT_CONFIG_GLOBAL="/dev/null",
    )
    proc = subprocess.run(
        ["git", "-C", str(repo_dir), *args],
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout.strip()


def _parse_github_slug(remote_url: str) -> str | None:
    cleaned = remote_url.strip().rstrip("/")
    if cleaned.endswith(".git"):
        cleaned = cleaned[:-4]
    ssh_m = re.match(r"^git@[^:]+:([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)$", cleaned)
    if ssh_m:
        return ssh_m.group(1)
    https_m = re.match(r"^https?://github\.com/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)$", cleaned)
    if https_m:
        return https_m.group(1)
    return None


def _resolve_local_api_token() -> str:
    for env_key in ("DISPATCH_GITHUB_TOKEN", "GH_TOKEN", "GITHUB_TOKEN"):
        val = os.environ.get(env_key, "").strip()
        if val:
            return val
    proc = subprocess.run(["gh", "auth", "token"], capture_output=True, text=True, check=False)
    if proc.returncode == 0 and proc.stdout.strip():
        return proc.stdout.strip()
    raise RuntimeError(
        "Unable to obtain local GitHub token. Run `gh auth login` or set DISPATCH_GITHUB_TOKEN."
    )


def request_github_presigned_tarball(slug: str, ref: str, token: str) -> str:
    """Calls GET /repos/{owner}/{repo}/tarball/{ref} without following 302 redirect.

    GitHub REST API responds with HTTP 302 Location -> codeload.github.com URL
    carrying a short-lived (~5 minute) pre-signed token. Zero bytes of archive
    are downloaded locally.
    """
    encoded_ref = urllib.parse.quote(ref, safe="")
    api_url = f"https://api.github.com/repos/{slug}/tarball/{encoded_ref}"
    req = urllib.request.Request(
        api_url,
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "public-ci-dispatcher/1.0",
        },
        method="GET",
    )
    try:
        with _NO_REDIRECT_OPENER.open(req, timeout=30) as resp:
            raise RuntimeError(f"Expected 302 redirect for {slug}@{ref}, got HTTP {resp.status}")
    except urllib.error.HTTPError as err:
        if err.code in (301, 302, 303, 307, 308):
            location = err.headers.get("Location", "").strip()
            if location:
                return location
        raise RuntimeError(f"GitHub API tarball presign failed for {slug}@{ref}: HTTP {err.code}") from err


def request_github_presigned_release_asset(slug: str, tag: str, asset_name: str, token: str) -> str:
    """Resolves release tag -> asset ID -> 302 pre-signed objects.githubusercontent.com URL."""
    encoded_tag = urllib.parse.quote(tag, safe="")
    rel_url = f"https://api.github.com/repos/{slug}/releases/tags/{encoded_tag}"
    req = urllib.request.Request(
        rel_url,
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "public-ci-dispatcher/1.0",
        },
        method="GET",
    )
    with urllib.request.urlopen(req, timeout=30) as resp:
        release_data = json.loads(resp.read().decode("utf-8"))

    asset_id = None
    for asset in release_data.get("assets", []):
        if asset.get("name") == asset_name:
            asset_id = asset.get("id")
            break
    if not asset_id:
        raise RuntimeError(f"Release asset '{asset_name}' not found in {slug}@{tag}")

    asset_api_url = f"https://api.github.com/repos/{slug}/releases/assets/{asset_id}"
    dl_req = urllib.request.Request(
        asset_api_url,
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/octet-stream",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "public-ci-dispatcher/1.0",
        },
        method="GET",
    )
    try:
        with _NO_REDIRECT_OPENER.open(dl_req, timeout=30) as resp:
            raise RuntimeError(f"Expected 302 redirect for asset {asset_id}, got {resp.status}")
    except urllib.error.HTTPError as err:
        if err.code in (301, 302, 303, 307, 308):
            location = err.headers.get("Location", "").strip()
            if location:
                return location
        raise RuntimeError(
            f"GitHub API release asset presign failed for {slug}:{asset_name}: HTTP {err.code}"
        ) from err


def _iter_workspace_files(root: Path, prefix: str, suffix: str) -> list[Path]:
    skip_dirs = {
        ".git",
        ".fvm",
        ".dart_tool",
        "build",
        ".worktrees",
        ".codex-worktrees",
        "Pods",
        "node_modules",
        "app_simulator",
        "example",
    }
    matched: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in skip_dirs)
        for fn in sorted(filenames):
            if fn.startswith(prefix) and fn.endswith(suffix):
                matched.append(Path(dirpath) / fn)
    return matched


def discover_flutter_git_deps(
    source_dir: Path,
    only_ssh: bool = False,
) -> list[dict[str, Any]]:
    """Scans all workspace pubspec*.yaml files to collect Git plugin dependencies."""
    git_block_re = re.compile(
        r"^  ([A-Za-z0-9_]+):[^\n]*\n    git:\s*\n((?:      .*(?:\n|$))+)",
        re.M,
    )
    grouped: dict[tuple[str, str], set[str]] = {}

    for pubspec in _iter_workspace_files(source_dir, "pubspec", ".yaml"):
        text = pubspec.read_text(encoding="utf-8", errors="ignore")
        for m in git_block_re.finditer(text):
            body = m.group(2)
            url_m = re.search(r'^\s*url:\s*"?([^"\n]+?)"?\s*$', body, re.M)
            ref_m = re.search(r'^\s*ref:\s*"?([^"\n]+?)"?\s*$', body, re.M)
            if not url_m:
                continue
            raw_url = url_m.group(1).strip()
            ref = ref_m.group(1).strip() if ref_m else "HEAD"
            slug = _parse_github_slug(raw_url)
            if not slug:
                continue
            if only_ssh and not raw_url.startswith("git@"):
                continue
            grouped.setdefault((slug, ref), set()).add(raw_url)

    results: list[dict[str, Any]] = []
    for (slug, ref), urls in sorted(grouped.items()):
        results.append(
            {
                "slug": slug,
                "repo_key": slug.split("/")[-1],
                "ref": ref,
                "match_urls": sorted(urls),
            }
        )
    return results


def discover_release_binary_assets(
    source_dir: Path,
    platform: str,
    lane: str,
) -> list[dict[str, Any]]:
    """Discovers `gh release download` binary dependencies in Fastfile & helper scripts."""
    discovered: list[dict[str, Any]] = []
    fastfile = source_dir / "fastlane" / "Fastfile"
    if fastfile.is_file():
        ftxt = fastfile.read_text(encoding="utf-8", errors="ignore")
        pattern = re.compile(
            r"gh\s+release\s+download\s+-p\s+([^\s;\"']+)\s+([^\s;\"']+)\s+--repo\s+([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)"
        )
        seen = set()
        for m in pattern.finditer(ftxt):
            asset_name, tag, slug = m.group(1), m.group(2), m.group(3)
            lower_asset = asset_name.lower()
            if platform == "ios" and "ios" not in lower_asset:
                continue
            if platform == "android":
                if "ios" in lower_asset:
                    continue
                is_play_aab = "google_play" in lane.lower() or "aab" in lane.lower()
                if is_play_aab and "android" in lower_asset:
                    continue
                if not is_play_aab and "android" not in lower_asset:
                    continue
            key = (slug, tag, asset_name)
            if key not in seen:
                seen.add(key)
                discovered.append(
                    {
                        "slug": slug,
                        "tag": tag,
                        "asset_name": asset_name,
                        "dest_dir": "",
                        "neutralize_script": "",
                    }
                )

    for sh_file in sorted(source_dir.glob("download_*.sh")):
        stxt = sh_file.read_text(encoding="utf-8", errors="ignore")
        repo_m = re.search(r'^REPO="([^"]+)"', stxt, re.M)
        ver_m = re.search(r'^VERSION="([^"]+)"', stxt, re.M)
        zip_m = re.search(r'^ZIP_NAME="([^"]+)"', stxt, re.M)
        dest_m = re.search(r'^DEST_DIR="([^"]+)"', stxt, re.M)
        if not (repo_m and ver_m and zip_m):
            continue
        slug = repo_m.group(1)
        tag = ver_m.group(1)
        asset_name = zip_m.group(1).replace("${PLATFORM}", platform).replace("$PLATFORM", platform)
        dest_dir = (
            dest_m.group(1).replace("${PLATFORM}", platform).replace("$PLATFORM", platform)
            if dest_m
            else ""
        )
        move_items = re.findall(r'^\s*mv\s+([A-Za-z0-9_.-]+)\s+"?\$\{?DEST_DIR\}?"?', stxt, re.M)
        discovered.append(
            {
                "slug": slug,
                "tag": tag,
                "asset_name": asset_name,
                "dest_dir": dest_dir,
                "move_extracted_to_dest": move_items if move_items else [],
                "neutralize_script": sh_file.name,
            }
        )

    return discovered


def discover_match_repo(
    source_dir: Path,
    lane: str,
    match_app_type_override: str = "",
) -> dict[str, str] | None:
    match_sh = source_dir / "match.sh"
    if not match_sh.is_file():
        return None
    txt = match_sh.read_text(encoding="utf-8", errors="ignore")
    url_m = re.search(r'^GIT_URL="([^"]+)"', txt, re.M)
    cn_m = re.search(r'^CN_GIT_BRANCH="([^"]+)"', txt, re.M)
    glo_m = re.search(r'^GLOBAL_GIT_BRANCH="([^"]+)"', txt, re.M)
    if not url_m:
        return None
    slug = _parse_github_slug(url_m.group(1))
    if not slug:
        return None

    app_type = match_app_type_override
    if not app_type:
        fastfile = source_dir / "fastlane" / "Fastfile"
        app_type = "cn"
        if fastfile.is_file():
            ftxt = fastfile.read_text(encoding="utf-8", errors="ignore")
            lane_block = re.search(
                rf"lane\s+:{re.escape(lane)}\b(.*?)(?:^\s*lane\s+:|\Z)",
                ftxt,
                re.S | re.M,
            )
            if lane_block and "--app-type global" in lane_block.group(1):
                app_type = "global"
            elif lane_block and "do_match_" in lane_block.group(1):
                called = re.findall(r"\b(do_match_[A-Za-z0-9_]+)\b", lane_block.group(1))
                for helper in called:
                    hm = re.search(
                        rf"private_lane\s+:{re.escape(helper)}\b(.*?)(?:^\s*(?:private_)?lane\s+:|\Z)",
                        ftxt,
                        re.S | re.M,
                    )
                    if hm and "--app-type global" in hm.group(1):
                        app_type = "global"

    branch = (glo_m.group(1) if glo_m else "main") if app_type == "global" else (cn_m.group(1) if cn_m else "main")
    return {
        "slug": slug,
        "branch": branch,
        "script_relpath": "match.sh",
    }


def issue_tencent_cos_sts(
    secret_id: str,
    secret_key: str,
    bucket: str,
    region: str,
    allow_prefixes: list[str],
    duration_seconds: int = 3600,
) -> dict[str, str]:
    """Mints short-lived least-privilege COS credentials via Tencent Cloud STS V3 API."""
    clean_bucket = bucket.replace("cos://", "").strip("/")
    appid_m = re.search(r"-(\d{8,})$", clean_bucket)
    if not appid_m:
        raise RuntimeError("COS bucket must end with '-<APPID>' to construct CAM STS resource ARN.")
    appid = appid_m.group(1)

    resources = []
    for pfx in allow_prefixes:
        clean_pfx = pfx.strip("/")
        resources.append(f"qcs::cos:{region}:uid/{appid}:{clean_bucket}/{clean_pfx}/*")

    policy = {
        "version": "2.0",
        "statement": [
            {
                "effect": "allow",
                "action": [
                    "name/cos:PutObject",
                    "name/cos:GetObject",
                    "name/cos:HeadObject",
                    "name/cos:DeleteObject",
                    "name/cos:InitiateMultipartUpload",
                    "name/cos:UploadPart",
                    "name/cos:CompleteMultipartUpload",
                    "name/cos:AbortMultipartUpload",
                    "name/cos:ListParts",
                ],
                "resource": resources,
            },
            {
                "effect": "allow",
                "action": ["name/cos:GetBucket"],
                "resource": [f"qcs::cos:{region}:uid/{appid}:{clean_bucket}/*"],
            },
        ],
    }

    service = "sts"
    host = "sts.tencentcloudapi.com"
    action = "GetFederationToken"
    version = "2018-08-13"
    timestamp = int(time.time())
    date_str = dt.datetime.fromtimestamp(timestamp, tz=dt.timezone.utc).strftime("%Y-%m-%d")

    req_payload = json.dumps(
        {
            "Name": f"ci-sts-{timestamp}",
            "Policy": json.dumps(policy, separators=(",", ":")),
            "DurationSeconds": duration_seconds,
        },
        separators=(",", ":"),
    )
    hashed_payload = hashlib.sha256(req_payload.encode("utf-8")).hexdigest()
    canonical_headers = f"content-type:application/json; charset=utf-8\nhost:{host}\nx-tc-action:{action.lower()}\n"
    signed_headers = "content-type;host;x-tc-action"
    canonical_req = f"POST\n/\n\n{canonical_headers}\n{signed_headers}\n{hashed_payload}"

    cred_scope = f"{date_str}/{service}/tc3_request"
    str_to_sign = (
        f"TC3-HMAC-SHA256\n{timestamp}\n{cred_scope}\n"
        f"{hashlib.sha256(canonical_req.encode('utf-8')).hexdigest()}"
    )

    def _sign(key: bytes, msg: str) -> bytes:
        return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()

    secret_date = _sign(("TC3" + secret_key).encode("utf-8"), date_str)
    secret_service = _sign(secret_date, service)
    secret_signing = _sign(secret_service, "tc3_request")
    signature = hmac.new(secret_signing, str_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()

    auth_header = (
        f"TC3-HMAC-SHA256 Credential={secret_id}/{cred_scope}, "
        f"SignedHeaders={signed_headers}, Signature={signature}"
    )
    req = urllib.request.Request(
        f"https://{host}/",
        data=req_payload.encode("utf-8"),
        headers={
            "Authorization": auth_header,
            "Content-Type": "application/json; charset=utf-8",
            "Host": host,
            "X-TC-Action": action,
            "X-TC-Timestamp": str(timestamp),
            "X-TC-Version": version,
            "X-TC-Region": region,
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=30) as resp:
        resp_data = json.loads(resp.read().decode("utf-8")).get("Response", {})
    if "Error" in resp_data:
        raise RuntimeError(f"Tencent STS error: {resp_data['Error'].get('Code')}")
    creds = resp_data["Credentials"]
    return {
        "bucket": clean_bucket,
        "region": region,
        "secret_id": creds["TmpSecretId"],
        "secret_key": creds["TmpSecretKey"],
        "session_token": creds["Token"],
        "expired_time": str(resp_data.get("ExpiredTime", "")),
    }


def _pack_encrypted_cos_snapshot(
    source_dir: Path,
    ref: str,
    git_deps: list[dict[str, Any]],
    gh_token: str,
    cos_bucket: str,
    cos_region: str,
    cos_secret_id: str,
    cos_secret_key: str,
    presign_ttl: int,
) -> tuple[str, str, str]:
    """Creates a one-time AES-256 encrypted source+deps bundle in private COS."""
    one_time_key = secrets.token_urlsafe(32)
    with tempfile.TemporaryDirectory(prefix="ci-snap-") as tmp:
        tmp_path = Path(tmp)
        bundle_root = tmp_path / "bundle"
        repo_out = bundle_root / "repo"
        deps_out = bundle_root / "deps"
        repo_out.mkdir(parents=True)
        deps_out.mkdir(parents=True)

        archive_bytes = subprocess.run(
            ["git", "-C", str(source_dir), "archive", "--format=tar", ref],
            env=dict(os.environ, GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL="/dev/null"),
            capture_output=True,
            check=True,
        ).stdout
        tar_tmp = tmp_path / "repo.tar"
        tar_tmp.write_bytes(archive_bytes)
        with tarfile.open(tar_tmp, "r") as tf:
            tf.extractall(repo_out)
        tar_tmp.unlink()

        for dep in git_deps:
            url = request_github_presigned_tarball(dep["slug"], dep["ref"], gh_token)
            dep_tar = tmp_path / f"{dep['repo_key']}.tar.gz"
            with urllib.request.urlopen(url, timeout=120) as r, dep_tar.open("wb") as out:
                shutil.copyfileobj(r, out)
            dep_dest = deps_out / f"{dep['repo_key']}-{dep['ref'][:12]}"
            dep_dest.mkdir(parents=True, exist_ok=True)
            with tarfile.open(dep_tar, "r:*") as tf:
                members = tf.getmembers()
                top = Path(members[0].name).parts[0] + "/" if members else ""
                for m in members:
                    if top and m.name.startswith(top):
                        m.name = m.name[len(top) :]
                    if m.name:
                        tf.extract(m, dep_dest)
            dep_tar.unlink()

        raw_bundle = tmp_path / "bundle.tar.gz"
        with tarfile.open(raw_bundle, "w:gz") as tf:
            tf.add(repo_out, arcname="repo")
            tf.add(deps_out, arcname="deps")

        enc_bundle = tmp_path / "bundle.tar.gz.enc"
        sha256_hex = encrypt_file(raw_bundle, enc_bundle, one_time_key)
        object_key = f"ci-snapshots/{int(time.time())}-{secrets.token_hex(8)}.tar.gz.enc"

        cos_client = CosHttpClient(
            bucket=cos_bucket,
            region=cos_region,
            secret_id=cos_secret_id,
            secret_key=cos_secret_key,
        )
        cos_client.upload_file(enc_bundle, object_key)
        presigned_url = generate_presigned_get_url(
            bucket=cos_bucket.replace("cos://", "").strip("/"),
            region=cos_region,
            object_key=object_key,
            secret_id=cos_secret_id,
            secret_key=cos_secret_key,
            ttl_seconds=presign_ttl,
        )
        return presigned_url, one_time_key, sha256_hex


def main() -> int:
    parser = argparse.ArgumentParser(description="Dispatch zero-credential public CI build.")
    parser.add_argument("--project", required=True, choices=["funapp", "syncdo"])
    parser.add_argument("--source-dir", required=True, type=Path, help="Local private repo path")
    parser.add_argument("--public-ci-repo", default=os.environ.get("PUBLIC_CI_REPO", ""), help="Owner/Repo of public CI")
    parser.add_argument("--ref", default="HEAD", help="Git commit/branch/tag in private repo")
    parser.add_argument(
        "--platform",
        required=True,
        choices=["android", "ios", "macos", "windows", "all"],
    )
    parser.add_argument("--lane", default="", help="Fastlane lane name (required for funapp)")
    parser.add_argument("--runner-os", default="macos-26", choices=["macos-26", "ubuntu-latest", "xcode-27"])
    parser.add_argument("--source-mode", default="presigned", choices=["presigned", "cos-snapshot"])
    parser.add_argument("--payload-ttl", type=int, default=900, help="Envelope anti-replay TTL (s)")
    parser.add_argument("--presign-ttl", type=int, default=3600, help="COS snapshot URL TTL (s)")
    parser.add_argument("--build-env", default="prod", choices=["prod", "test"])
    parser.add_argument("--release-name", default="")
    parser.add_argument("--cos-prefix", default="")
    parser.add_argument("--skip-notarize", action="store_true")
    parser.add_argument("--match-app-type", default="", choices=["", "cn", "global"])
    parser.add_argument("--only-ssh-deps", action="store_true", help="Only presign SSH git@ dependencies")
    parser.add_argument(
        "--issue-cos-sts",
        action="store_true",
        help="Mint short-lived least-privilege Tencent COS STS credentials locally",
    )
    parser.add_argument("--sts-duration", type=int, default=3600)
    parser.add_argument(
        "--no-auto-approve",
        action="store_true",
        help="Skip automatic GitHub API approval of Protected Environment pending deployments",
    )
    parser.add_argument("--dry-run", action="store_true", help="Inspect discovery & envelope size without network/dispatch")
    args = parser.parse_args()

    source_dir = args.source_dir.resolve()
    if not (source_dir / ".git").exists():
        raise SystemExit(f"Source directory is not a Git repository: {source_dir}")

    if args.project == "funapp":
        if args.platform not in ("android", "ios"):
            raise SystemExit("Project 'funapp' requires --platform android|ios.")
        if not args.lane:
            raise SystemExit("Project 'funapp' requires --lane <fastlane_lane>.")
    else:
        if args.platform not in ("macos", "windows", "all"):
            raise SystemExit("Project 'syncdo' requires --platform macos|windows|all.")

    remote_url = _git_cmd(source_dir, "remote", "get-url", "origin")
    main_slug = _parse_github_slug(remote_url)
    if not main_slug:
        raise SystemExit(f"Cannot parse GitHub owner/repo from origin remote: {remote_url}")

    resolved_sha = _git_cmd(source_dir, "rev-parse", args.ref)
    commit_count = int(_git_cmd(source_dir, "rev-list", "--count", resolved_sha))
    try:
        source_branch = _git_cmd(source_dir, "rev-parse", "--abbrev-ref", args.ref)
    except Exception:
        source_branch = "main"

    git_deps = (
        discover_flutter_git_deps(source_dir, only_ssh=args.only_ssh_deps)
        if args.project == "funapp"
        else []
    )
    rel_assets = (
        discover_release_binary_assets(source_dir, args.platform, args.lane)
        if args.project == "funapp"
        else []
    )
    match_info = (
        discover_match_repo(source_dir, args.lane, args.match_app_type)
        if (args.project == "funapp" and args.platform == "ios")
        else None
    )

    manifest: dict[str, Any] = {
        "project": args.project,
        "platform": args.platform,
        "source_mode": args.source_mode,
        "source_sha": resolved_sha,
        "source_branch": source_branch,
        "commit_count": commit_count,
        "target_lane": args.lane,
        "build_env": args.build_env,
        "release_name": args.release_name,
        "cos_prefix": args.cos_prefix,
        "skip_notarize": bool(args.skip_notarize),
        "git_deps": [],
        "release_assets": [],
    }

    if args.dry_run:
        manifest["main_tarball_url"] = f"https://codeload.github.com/<REDACTED_SLUG>/legacy.tar.gz/{resolved_sha[:12]}?token=<REDACTED_5MIN>"
        for dep in git_deps:
            manifest["git_deps"].append(
                {
                    "repo_key": dep["repo_key"],
                    "ref": dep["ref"],
                    "match_urls": dep["match_urls"],
                    "tarball_url": f"https://codeload.github.com/<REDACTED_SLUG>/legacy.tar.gz/{dep['ref'][:12]}?token=<REDACTED_5MIN>",
                }
            )
        for asset in rel_assets:
            manifest["release_assets"].append(
                {
                    "asset_name": asset["asset_name"],
                    "dest_dir": asset["dest_dir"],
                    "move_extracted_to_dest": asset.get("move_extracted_to_dest", []),
                    "neutralize_script": asset["neutralize_script"],
                    "presigned_url": f"https://objects.githubusercontent.com/<REDACTED_ASSET>/{asset['asset_name']}",
                }
            )
        if match_info:
            manifest["match_repo"] = {
                "branch": match_info["branch"],
                "script_relpath": match_info["script_relpath"],
                "tarball_url": f"https://codeload.github.com/<REDACTED_SLUG>/legacy.tar.gz/{match_info['branch']}?token=<REDACTED_5MIN>",
            }
        dummy_key = os.environ.get("DISPATCH_PAYLOAD_KEY", "dry-run-placeholder-secret-key-32bytes")
        sealed = seal_manifest(manifest, dummy_key, ttl_seconds=args.payload_ttl)
        summary = {
            "dry_run": True,
            "project": args.project,
            "platform": args.platform,
            "resolved_sha": resolved_sha[:12],
            "commit_count": commit_count,
            "git_deps_count": len(manifest["git_deps"]),
            "git_deps": [f"{d['repo_key']}@{d['ref'][:10]}" for d in manifest["git_deps"]],
            "release_assets_count": len(manifest["release_assets"]),
            "release_assets": [a["asset_name"] for a in manifest["release_assets"]],
            "match_branch": match_info["branch"] if match_info else None,
            "sealed_payload_bytes": len(sealed),
            "workflow_dispatch_limit_bytes": 65535,
        }
        print(json.dumps(summary, indent=2, ensure_ascii=False))
        return 0

    payload_secret = os.environ.get("DISPATCH_PAYLOAD_KEY", "").strip()
    if not payload_secret:
        raise SystemExit("DISPATCH_PAYLOAD_KEY environment variable is required for live dispatch.")
    if not args.public_ci_repo:
        raise SystemExit("--public-ci-repo <Owner/Repo> (or PUBLIC_CI_REPO) is required for live dispatch.")

    gh_token = _resolve_local_api_token()

    if args.source_mode == "cos-snapshot":
        cos_bucket = os.environ["COS_BUCKET"]
        cos_region = os.environ["COS_REGION"]
        cos_sid = os.environ["COS_SECRET_ID"]
        cos_skey = os.environ["COS_SECRET_KEY"]
        snap_url, snap_key, snap_sha = _pack_encrypted_cos_snapshot(
            source_dir=source_dir,
            ref=resolved_sha,
            git_deps=git_deps,
            gh_token=gh_token,
            cos_bucket=cos_bucket,
            cos_region=cos_region,
            cos_secret_id=cos_sid,
            cos_secret_key=cos_skey,
            presign_ttl=args.presign_ttl,
        )
        manifest["snapshot_url"] = snap_url
        manifest["snapshot_key"] = snap_key
        manifest["snapshot_sha256"] = snap_sha
    else:
        manifest["main_tarball_url"] = request_github_presigned_tarball(main_slug, resolved_sha, gh_token)
        for dep in git_deps:
            manifest["git_deps"].append(
                {
                    "repo_key": dep["repo_key"],
                    "ref": dep["ref"],
                    "match_urls": dep["match_urls"],
                    "tarball_url": request_github_presigned_tarball(dep["slug"], dep["ref"], gh_token),
                }
            )

    for asset in rel_assets:
        try:
            presigned = request_github_presigned_release_asset(
                asset["slug"], asset["tag"], asset["asset_name"], gh_token
            )
            manifest["release_assets"].append(
                {
                    "asset_name": asset["asset_name"],
                    "dest_dir": asset["dest_dir"],
                    "move_extracted_to_dest": asset.get("move_extracted_to_dest", []),
                    "neutralize_script": asset["neutralize_script"],
                    "presigned_url": presigned,
                }
            )
        except Exception:
            if asset.get("neutralize_script") and args.platform == "android":
                manifest["release_assets"].append({"neutralize_only": True, "neutralize_script": asset["neutralize_script"]})
                continue
            local_dest = (source_dir / asset.get("dest_dir", "")).resolve() if asset.get("dest_dir") else None
            if (
                local_dest
                and local_dest.is_dir()
                and any(local_dest.iterdir())
                and all(os.environ.get(k) for k in ("COS_BUCKET", "COS_REGION", "COS_SECRET_ID", "COS_SECRET_KEY"))
            ):
                one_time_key = secrets.token_urlsafe(32)
                with tempfile.TemporaryDirectory(prefix="ci-asset-") as atmp:
                    raw_tar = Path(atmp) / "local-asset.tar.gz"
                    enc_tar = Path(atmp) / "local-asset.tar.gz.enc"
                    with tarfile.open(raw_tar, "w:gz") as tf:
                        for child in sorted(local_dest.iterdir()):
                            tf.add(child, arcname=child.name)
                    asset_sha = encrypt_file(raw_tar, enc_tar, one_time_key)
                    obj_key = f"ci-snapshots/asset-{int(time.time())}-{secrets.token_hex(6)}.tar.gz.enc"
                    CosHttpClient(
                        bucket=os.environ["COS_BUCKET"],
                        region=os.environ["COS_REGION"],
                        secret_id=os.environ["COS_SECRET_ID"],
                        secret_key=os.environ["COS_SECRET_KEY"],
                    ).upload_file(enc_tar, obj_key)
                    cos_url = generate_presigned_get_url(
                        bucket=os.environ["COS_BUCKET"].replace("cos://", "").strip("/"),
                        region=os.environ["COS_REGION"],
                        object_key=obj_key,
                        secret_id=os.environ["COS_SECRET_ID"],
                        secret_key=os.environ["COS_SECRET_KEY"],
                        ttl_seconds=args.presign_ttl,
                    )
                manifest["release_assets"].append(
                    {
                        "encrypted_cos_asset": True,
                        "asset_name": "local-asset.tar.gz",
                        "dest_dir": asset["dest_dir"],
                        "neutralize_script": asset["neutralize_script"],
                        "presigned_url": cos_url,
                        "enc_key": one_time_key,
                        "sha256": asset_sha,
                    }
                )
                continue
            raise

    if match_info:
        manifest["match_repo"] = {
            "branch": match_info["branch"],
            "script_relpath": match_info["script_relpath"],
            "tarball_url": request_github_presigned_tarball(
                match_info["slug"], match_info["branch"], gh_token
            ),
        }

    if args.issue_cos_sts:
        cos_bucket = os.environ["COS_BUCKET"]
        cos_region = os.environ["COS_REGION"]
        cos_sid = os.environ["COS_SECRET_ID"]
        cos_skey = os.environ["COS_SECRET_KEY"]
        prefixes = ["ci-logs", "pc"]
        pub_sh = source_dir / "distribute" / "publish.sh"
        if pub_sh.is_file():
            pm = re.search(
                r'^COS_PREFIX="([^"]+)"',
                pub_sh.read_text(encoding="utf-8", errors="ignore"),
                re.M,
            )
            if pm:
                prefixes.append(pm.group(1))
        if args.cos_prefix:
            prefixes.append(args.cos_prefix)
        manifest["cos_sts"] = issue_tencent_cos_sts(
            secret_id=cos_sid,
            secret_key=cos_skey,
            bucket=cos_bucket,
            region=cos_region,
            allow_prefixes=prefixes,
            duration_seconds=args.sts_duration,
        )

    sealed_payload = seal_manifest(manifest, payload_secret, ttl_seconds=args.payload_ttl)
    if len(sealed_payload) > 60000:
        raise SystemExit(f"Sealed payload too large for workflow_dispatch ({len(sealed_payload)}B).")

    workflow_file = "build-funapp.yml" if args.project == "funapp" else "build-syncdo.yml"
    cmd = [
        "gh",
        "workflow",
        "run",
        workflow_file,
        "--repo",
        args.public_ci_repo,
        "--ref",
        "main",
        "-f",
        f"platform={args.platform}",
        "-f",
        f"payload_enc={sealed_payload}",
    ]
    if args.project == "funapp":
        cmd.extend(["-f", f"runner_os={args.runner_os}"])

    dispatch_epoch = int(time.time()) - 5
    for attempt in range(1, 4):
        try:
            subprocess.run(cmd, check=True)
            break
        except subprocess.CalledProcessError as exc:
            if attempt >= 3:
                raise
            wait_s = attempt * 3
            print(
                f"GitHub workflow dispatch returned exit {exc.returncode} (attempt {attempt}/3); retrying in {wait_s}s...",
                file=sys.stderr,
            )
            time.sleep(wait_s)

    approved_url = ""
    if not args.no_auto_approve:
        headers = {
            "Authorization": f"Bearer {gh_token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "public-ci-dispatcher/1.0",
        }
        runs_api = f"https://api.github.com/repos/{args.public_ci_repo}/actions/workflows/{workflow_file}/runs?event=workflow_dispatch&per_page=5"
        for _ in range(12):
            time.sleep(2)
            try:
                with urllib.request.urlopen(urllib.request.Request(runs_api, headers=headers), timeout=15) as r:
                    runs = json.loads(r.read().decode("utf-8")).get("workflow_runs", [])
                target_run = None
                for item in runs:
                    created_str = item.get("created_at", "")
                    created_ts = int(
                        dt.datetime.strptime(created_str, "%Y-%m-%dT%H:%M:%SZ")
                        .replace(tzinfo=dt.timezone.utc)
                        .timestamp()
                    ) if created_str else 0
                    if created_ts >= dispatch_epoch:
                        target_run = item
                        break
                if not target_run:
                    continue
                rid = target_run["id"]
                pend_api = f"https://api.github.com/repos/{args.public_ci_repo}/actions/runs/{rid}/pending_deployments"
                with urllib.request.urlopen(urllib.request.Request(pend_api, headers=headers), timeout=15) as pr:
                    pending = json.loads(pr.read().decode("utf-8"))
                env_ids = [p["environment"]["id"] for p in pending if p.get("environment", {}).get("id")]
                if not env_ids:
                    if target_run.get("status") in ("in_progress", "completed"):
                        approved_url = target_run.get("html_url", "")
                        break
                    continue
                approve_body = json.dumps(
                    {
                        "environment_ids": env_ids,
                        "state": "approved",
                        "comment": "Auto-approved by authenticated local release dispatcher",
                    }
                ).encode("utf-8")
                areq = urllib.request.Request(
                    pend_api,
                    data=approve_body,
                    headers={**headers, "Content-Type": "application/json"},
                    method="POST",
                )
                with urllib.request.urlopen(areq, timeout=15):
                    approved_url = target_run.get("html_url", f"https://github.com/{args.public_ci_repo}/actions/runs/{rid}")
                    break
            except Exception:
                continue

    if approved_url:
        print(
            f"Dispatched & AUTO-APPROVED {workflow_file} on {args.public_ci_repo}@main "
            f"(payload={len(sealed_payload)}B, mode={args.source_mode}):\n  {approved_url}"
        )
    else:
        print(
            f"Dispatched {workflow_file} on {args.public_ci_repo}@main "
            f"(payload={len(sealed_payload)}B, mode={args.source_mode}).\n"
            f"Approve Protected Environment deployment promptly (within 5 min for presigned mode):\n"
            f"  https://github.com/{args.public_ci_repo}/actions"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
