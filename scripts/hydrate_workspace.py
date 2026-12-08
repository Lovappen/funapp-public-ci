#!/usr/bin/env python3
"""CI Runner Workspace Hydrator (runs strictly inside scripts/run_isolated.sh).

Unseals the authenticated dispatch manifest from DISPATCH_PAYLOAD using
DISPATCH_PAYLOAD_KEY, fetches ephemeral 5-minute pre-signed tarballs (or decrypts
an encrypted COS snapshot), rewrites private Git plugin dependencies to local
`path:` dependencies, pre-stages release binary archives and encrypted Match
profiles, and writes runtime parameters strictly inside $RUNNER_TEMP (mode 0600).
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tarfile
import urllib.request
import zipfile
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR))

from crypto_envelope import decrypt_file, unseal_manifest  # noqa: E402


def _chmod_600(path: Path) -> None:
    path.chmod(stat.S_IRUSR | stat.S_IWUSR)


def _download_url(url: str, dest: Path, timeout: int = 300) -> None:
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "public-ci-hydrator/1.0"},
        method="GET",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp, dest.open("wb") as out:
        shutil.copyfileobj(resp, out, length=1024 * 1024)


def _safe_extract_tar(archive_path: Path, target_dir: Path, strip_top_dir: bool = True) -> None:
    target_dir.mkdir(parents=True, exist_ok=True)
    target_resolved = target_dir.resolve()

    with tarfile.open(archive_path, mode="r:*") as tf:
        members = [m for m in tf.getmembers() if m.name and m.name != "."]
        common_prefix = ""
        if strip_top_dir and members:
            first_parts = {Path(m.name).parts[0] for m in members if Path(m.name).parts}
            if len(first_parts) == 1:
                only_root = next(iter(first_parts))
                if any(len(Path(m.name).parts) > 1 for m in members):
                    common_prefix = only_root + "/"

        for member in members:
            if member.name == "pax_global_header":
                continue
            rel_name = member.name
            if common_prefix:
                if rel_name == common_prefix.rstrip("/"):
                    continue
                if rel_name.startswith(common_prefix):
                    rel_name = rel_name[len(common_prefix) :]
            rel_path = Path(rel_name)
            if rel_path.is_absolute() or ".." in rel_path.parts:
                raise RuntimeError(f"Unsafe path in tar archive: {member.name}")

            dest_path = (target_resolved / rel_path).resolve()
            if dest_path != target_resolved and target_resolved not in dest_path.parents:
                raise RuntimeError(f"Tar extraction escaped target root: {member.name}")

            if member.isdir():
                dest_path.mkdir(parents=True, exist_ok=True)
            elif member.issym():
                link_target = Path(member.linkname)
                if link_target.is_absolute():
                    raise RuntimeError(f"Absolute symlink forbidden in tar: {member.name}")
                resolved_link = (dest_path.parent / link_target).resolve()
                if resolved_link != target_resolved and target_resolved not in resolved_link.parents:
                    raise RuntimeError(f"Symlink escapes target root: {member.name}")
                dest_path.parent.mkdir(parents=True, exist_ok=True)
                if dest_path.exists() or dest_path.is_symlink():
                    dest_path.unlink()
                os.symlink(member.linkname, dest_path)
            elif member.isfile():
                dest_path.parent.mkdir(parents=True, exist_ok=True)
                extracted = tf.extractfile(member)
                if extracted is None:
                    continue
                with extracted, dest_path.open("wb") as out:
                    shutil.copyfileobj(extracted, out)
                if member.mode & 0o111:
                    dest_path.chmod(0o755)


def _safe_extract_zip(zip_path: Path, target_dir: Path) -> None:
    target_dir.mkdir(parents=True, exist_ok=True)
    target_resolved = target_dir.resolve()
    with zipfile.ZipFile(zip_path, "r") as zf:
        for info in zf.infolist():
            rel_path = Path(info.filename)
            if rel_path.is_absolute() or ".." in rel_path.parts:
                raise RuntimeError(f"Unsafe path in zip archive: {info.filename}")
            dest_path = (target_resolved / rel_path).resolve()
            if dest_path != target_resolved and target_resolved not in dest_path.parents:
                raise RuntimeError(f"Zip extraction escaped target root: {info.filename}")
            if info.is_dir():
                dest_path.mkdir(parents=True, exist_ok=True)
                continue
            dest_path.parent.mkdir(parents=True, exist_ok=True)
            attr_hi = info.external_attr >> 16
            if stat.S_ISLNK(attr_hi):
                link_target = zf.read(info).decode("utf-8")
                if Path(link_target).is_absolute():
                    raise RuntimeError(f"Absolute symlink in zip forbidden: {info.filename}")
                resolved_link = (dest_path.parent / link_target).resolve()
                if resolved_link != target_resolved and target_resolved not in resolved_link.parents:
                    raise RuntimeError(f"Zip symlink escapes root: {info.filename}")
                if dest_path.exists() or dest_path.is_symlink():
                    dest_path.unlink()
                os.symlink(link_target, dest_path)
            else:
                with zf.open(info) as src, dest_path.open("wb") as out:
                    shutil.copyfileobj(src, out)
                if attr_hi & 0o111:
                    dest_path.chmod(0o755)


def _init_local_git_metadata(repo_dir: Path, branch: str, commit_count: int) -> None:
    env = dict(
        os.environ,
        GIT_CONFIG_NOSYSTEM="1",
        GIT_CONFIG_GLOBAL="/dev/null",
        GIT_AUTHOR_NAME="ci-builder",
        GIT_AUTHOR_EMAIL="ci-builder@localhost",
        GIT_COMMITTER_NAME="ci-builder",
        GIT_COMMITTER_EMAIL="ci-builder@localhost",
    )
    if not (repo_dir / ".git").exists():
        subprocess.run(["git", "init", "-q", "-b", branch], cwd=repo_dir, env=env, check=True)
        subprocess.run(["git", "add", "-A"], cwd=repo_dir, env=env, check=True)
        subprocess.run(
            ["git", "commit", "-q", "--no-gpg-sign", "-m", "hydrated-snapshot"],
            cwd=repo_dir,
            env=env,
            check=True,
        )

    if commit_count > 0:
        (repo_dir / ".z_commits.ci").write_text(f"{commit_count}\n", encoding="utf-8")
        fastlane_dir = repo_dir / "fastlane"
        if fastlane_dir.is_dir():
            (fastlane_dir / ".z_commits.ci").write_text(f"{commit_count}\n", encoding="utf-8")


def _iter_pubspec_files(root: Path, suffix: str) -> list[Path]:
    skip_dirs = {".git", ".fvm", ".dart_tool", "build", "Pods", "node_modules"}
    matched: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in skip_dirs)
        for fn in sorted(filenames):
            if fn.startswith("pubspec") and fn.endswith(suffix):
                matched.append(Path(dirpath) / fn)
    return matched


def _discover_package_dirs(deps_root: Path) -> dict[str, Path]:
    pkg_map: dict[str, Path] = {}
    for pubspec in _iter_pubspec_files(deps_root, ".yaml"):
        if "/example/" in pubspec.as_posix():
            continue
        try:
            content = pubspec.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        m = re.search(r"^name:\s*([A-Za-z0-9_]+)\s*$", content, re.M)
        if m:
            pkg_map[m.group(1)] = pubspec.parent.resolve()
    return pkg_map


def _rewrite_pubspecs_and_locks(
    repo_dir: Path,
    url_to_local_dir: dict[str, Path],
    pkg_dir_map: dict[str, Path],
) -> int:
    rewritten_count = 0
    git_block_re = re.compile(
        r"^(?P<indent>  )(?P<pkg>[A-Za-z0-9_]+):(?P<comment>[^\n]*)\n"
        r"    git:\s*\n"
        r"(?P<body>(?:      .*(?:\n|$))+)",
        re.M,
    )
    local_override_re = re.compile(
        r"^(?P<indent>  )(?P<pkg>[A-Za-z0-9_]+):\s*#\s*local-[^\n]*\n"
        r"    path:\s*[^\n]+(?:\n|$)",
        re.M,
    )

    for pubspec in _iter_pubspec_files(repo_dir, ".yaml"):
        original = pubspec.read_text(encoding="utf-8", errors="ignore")

        def _replace_git(match: re.Match[str]) -> str:
            nonlocal rewritten_count
            pkg = match.group("pkg")
            comment = match.group("comment")
            body = match.group("body")
            url_m = re.search(r'^\s*url:\s*"?([^"\n]+?)"?\s*$', body, re.M)
            sub_m = re.search(r'^\s*path:\s*"?([^"\n]+?)"?\s*$', body, re.M)
            if not url_m:
                return match.group(0)
            raw_url = url_m.group(1).strip()
            local_base = url_to_local_dir.get(raw_url)
            if local_base is None:
                return match.group(0)
            resolved_dir = (local_base / sub_m.group(1).strip()).resolve() if sub_m else local_base.resolve()
            rewritten_count += 1
            return f'  {pkg}:{comment}\n    path: "{resolved_dir.as_posix()}"\n'

        updated = git_block_re.sub(_replace_git, original)

        def _replace_local_dev(match: re.Match[str]) -> str:
            nonlocal rewritten_count
            pkg = match.group("pkg")
            target = pkg_dir_map.get(pkg)
            if target is None:
                return match.group(0)
            rewritten_count += 1
            return f'  {pkg}:\n    path: "{target.as_posix()}"\n'

        updated = local_override_re.sub(_replace_local_dev, updated)
        if updated != original:
            pubspec.write_text(updated, encoding="utf-8")

    lock_stanza_re = re.compile(r"^  ([A-Za-z0-9_]+):\n((?:    .*(?:\n|$))+)", re.M)
    for lockfile in _iter_pubspec_files(repo_dir, ".lock"):
        original = lockfile.read_text(encoding="utf-8", errors="ignore")

        def _clean_lock(match: re.Match[str]) -> str:
            body = match.group(2)
            if not re.search(r"^    source:\s*git\s*$", body, re.M):
                return match.group(0)
            url_m = re.search(r'^\s*url:\s*"?([^"\n]+?)"?\s*$', body, re.M)
            if url_m and url_m.group(1).strip() in url_to_local_dir:
                return ""
            return match.group(0)

        updated = lock_stanza_re.sub(_clean_lock, original)
        if updated != original:
            lockfile.write_text(updated, encoding="utf-8")

    return rewritten_count


def _stage_release_assets(repo_dir: Path, downloads_dir: Path, assets: list[dict[str, Any]]) -> None:
    for idx, asset in enumerate(assets):
        if asset.get("neutralize_only"):
            sp = (repo_dir / asset.get("neutralize_script", "")).resolve()
            if sp.is_file() and repo_dir.resolve() in sp.parents:
                sp.write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
                sp.chmod(0o755)
            continue
        url = asset["presigned_url"]
        name = Path(asset.get("asset_name", f"asset-{idx}.zip")).name
        dest_rel = asset.get("dest_dir", "").strip()
        dest_dir = (repo_dir / dest_rel).resolve() if dest_rel else repo_dir.resolve()
        if dest_dir != repo_dir.resolve() and repo_dir.resolve() not in dest_dir.parents:
            raise RuntimeError(f"Invalid release asset destination: {dest_rel}")

        if asset.get("encrypted_cos_asset"):
            enc_path = downloads_dir / f"rel-{idx}.tar.gz.enc"
            archive_path = downloads_dir / f"rel-{idx}.tar.gz"
            _download_url(url, enc_path)
            decrypt_file(enc_path, archive_path, asset["enc_key"], expected_sha256=asset.get("sha256", ""))
            enc_path.unlink(missing_ok=True)
            _safe_extract_tar(archive_path, dest_dir, strip_top_dir=False)
            archive_path.unlink(missing_ok=True)
        else:
            archive_path = downloads_dir / f"rel-{idx}-{name}"
            _download_url(url, archive_path)
            if name.endswith(".zip"):
                _safe_extract_zip(archive_path, dest_dir)
            else:
                _safe_extract_tar(archive_path, dest_dir, strip_top_dir=False)
            archive_path.unlink(missing_ok=True)

        script_rel = asset.get("neutralize_script", "").strip()
        if script_rel:
            script_path = (repo_dir / script_rel).resolve()
            if repo_dir.resolve() in script_path.parents and script_path.is_file():
                move_items = asset.get("move_extracted_to_dest", [])
                if move_items and dest_rel:
                    target_dest = (repo_dir / dest_rel).resolve()
                    target_dest.mkdir(parents=True, exist_ok=True)
                    for item_name in move_items:
                        candidate = repo_dir / Path(item_name).name
                        if candidate.exists():
                            dst_item = target_dest / candidate.name
                            if dst_item.exists():
                                shutil.rmtree(dst_item) if dst_item.is_dir() else dst_item.unlink()
                            shutil.move(str(candidate), str(dst_item))
                script_path.write_text(
                    "#!/usr/bin/env bash\n# Pre-staged by hydrate_workspace.py (zero GH_TOKEN)\nexit 0\n",
                    encoding="utf-8",
                )
                script_path.chmod(0o755)


def _stage_match_repo(repo_dir: Path, work_dir: Path, downloads_dir: Path, match_cfg: dict[str, Any]) -> None:
    url = match_cfg.get("tarball_url", "")
    branch = match_cfg.get("branch", "main")
    script_rel = match_cfg.get("script_relpath", "match.sh")
    if not url:
        return

    tar_path = downloads_dir / "match-repo.tar.gz"
    _download_url(url, tar_path)
    match_dir = (work_dir / "match-repo").resolve()
    if match_dir.exists():
        shutil.rmtree(match_dir)
    _safe_extract_tar(tar_path, match_dir, strip_top_dir=True)
    tar_path.unlink(missing_ok=True)

    env = dict(
        os.environ,
        GIT_CONFIG_NOSYSTEM="1",
        GIT_CONFIG_GLOBAL="/dev/null",
        GIT_AUTHOR_NAME="ci-match",
        GIT_AUTHOR_EMAIL="ci-match@localhost",
        GIT_COMMITTER_NAME="ci-match",
        GIT_COMMITTER_EMAIL="ci-match@localhost",
    )
    subprocess.run(["git", "init", "-q", "-b", branch], cwd=match_dir, env=env, check=True)
    subprocess.run(["git", "add", "-A"], cwd=match_dir, env=env, check=True)
    subprocess.run(
        ["git", "commit", "-q", "--no-gpg-sign", "-m", "match-snapshot"],
        cwd=match_dir,
        env=env,
        check=True,
    )

    script_path = (repo_dir / script_rel).resolve()
    if repo_dir.resolve() in script_path.parents and script_path.is_file():
        text = script_path.read_text(encoding="utf-8")
        text = re.sub(
            r'^GIT_URL=.*$',
            f'GIT_URL="file://{match_dir.as_posix()}"',
            text,
            flags=re.M,
        )
        text = re.sub(
            r'^\s*command="\$command --git_private_key \\"\$GIT_PRIVATE_KEY\\""\s*$',
            '  # git_private_key omitted for local file:// match repository',
            text,
            flags=re.M,
        )
        script_path.write_text(text, encoding="utf-8")


def _sanitize_cloud_fastfile_and_gradle(repo_dir: Path) -> None:
    ndk_re = re.compile(r"""ndkPath\s*=?\s*["'][^"']*PlaybackEngines/AndroidPlayer/NDK["']""")
    for dp, dns, fns in os.walk(repo_dir, followlinks=False):
        dns[:] = [d for d in dns if d not in (".git", ".dart_tool", "Pods")]
        for fn in fns:
            if fn.endswith((".gradle", ".gradle.kts")):
                gp = Path(dp) / fn
                gt = gp.read_text(encoding="utf-8", errors="ignore")
                if "PlaybackEngines/AndroidPlayer/NDK" in gt:
                    gp.write_text(
                        ndk_re.sub('ndkPath System.getenv("ANDROID_NDK_HOME") ?: ""', gt),
                        encoding="utf-8",
                    )
    fastfile = repo_dir / "fastlane" / "Fastfile"
    if fastfile.is_file():
        txt = fastfile.read_text(encoding="utf-8", errors="ignore")
        txt = txt.replace(
            'cmd = "cd .. && ./distribute/publish-internal.sh"',
            'cmd = (ENV["COS_BUCKET"].to_s.empty? ? "cd .. && ./distribute/publish-internal.sh" : "cd .. && ./distribute/publish.sh") +',
        )
        txt = re.sub(
            r'DEV_KEY\s*=\s*"[0-9a-fA-F-]{20,}"',
            'DEV_KEY = ENV.fetch("WECOM_WEBHOOK_KEY", "")',
            txt,
        )
        txt = txt.replace("keys = [DEV_KEY]", "keys = DEV_KEY.empty? ? [] : [DEV_KEY]")
        txt = re.sub(r"^\s*puts\s+url\s*$", "    # redacted webhook url stdout", txt, flags=re.M)
        fastfile.write_text(txt, encoding="utf-8")

    cos_uploader = repo_dir / "scripts" / "upload-cos-artifacts.py"
    if cos_uploader.is_file():
        txt = cos_uploader.read_text(encoding="utf-8", errors="ignore")
        if "COS_SESSION_TOKEN" not in txt and "CosConfig(" in txt:
            txt = txt.replace(
                'Scheme="https",',
                'Scheme="https",\n        Token=os.environ.get("COS_SESSION_TOKEN") or None,',
            )
            cos_uploader.write_text(txt, encoding="utf-8")

    syncdo_build_sh = repo_dir / "scripts" / "build-and-upload-cos.sh"
    if syncdo_build_sh.is_file():
        stxt = syncdo_build_sh.read_text(encoding="utf-8", errors="ignore")
        stxt = stxt.replace(
            'python3 -m venv "$venv_dir"',
            '"$(command -v python3 || command -v python)" -m venv "$venv_dir"',
        )
        stxt = stxt.replace(
            'source "$venv_dir/bin/activate"',
            'if [[ -f "$venv_dir/bin/activate" ]]; then source "$venv_dir/bin/activate"; else source "$venv_dir/Scripts/activate"; fi',
        )
        if "compute_sha256" not in stxt:
            stxt = stxt.replace(
                "shasum -a 256",
                "(command -v shasum >/dev/null 2>&1 && shasum -a 256 || sha256sum)",
            )
        syncdo_build_sh.write_text(stxt, encoding="utf-8")


def main() -> int:
    runner_temp = os.environ.get("RUNNER_TEMP", "")
    if not runner_temp:
        raise RuntimeError("RUNNER_TEMP is required.")
    payload_token = os.environ.get("DISPATCH_PAYLOAD", "").strip()
    payload_secret = os.environ.get("DISPATCH_PAYLOAD_KEY", "").strip()
    if not payload_token or not payload_secret:
        raise RuntimeError("DISPATCH_PAYLOAD and DISPATCH_PAYLOAD_KEY are required.")

    manifest = unseal_manifest(payload_token, payload_secret, enforce_expiry=True)

    work_dir = Path(runner_temp).resolve() / "work"
    downloads_dir = work_dir / "downloads"
    repo_dir = work_dir / "repo"
    deps_root = work_dir / "deps"
    for d in (work_dir, downloads_dir, deps_root):
        d.mkdir(parents=True, exist_ok=True)

    source_mode = manifest.get("source_mode", "presigned")
    if source_mode == "cos-snapshot":
        enc_archive = downloads_dir / "snapshot.tar.gz.enc"
        dec_archive = downloads_dir / "snapshot.tar.gz"
        _download_url(manifest["snapshot_url"], enc_archive)
        decrypt_file(
            enc_archive,
            dec_archive,
            manifest["snapshot_key"],
            expected_sha256=manifest.get("snapshot_sha256", ""),
        )
        enc_archive.unlink(missing_ok=True)
        _safe_extract_tar(dec_archive, work_dir / "bundle", strip_top_dir=False)
        dec_archive.unlink(missing_ok=True)
        bundle_repo = work_dir / "bundle" / "repo"
        if bundle_repo.is_dir():
            if repo_dir.exists():
                shutil.rmtree(repo_dir)
            shutil.move(str(bundle_repo), str(repo_dir))
        bundle_deps = work_dir / "bundle" / "deps"
        if bundle_deps.is_dir():
            if deps_root.exists():
                shutil.rmtree(deps_root)
            shutil.move(str(bundle_deps), str(deps_root))
    else:
        main_tar = downloads_dir / "main.tar.gz"
        _download_url(manifest["main_tarball_url"], main_tar)
        if repo_dir.exists():
            shutil.rmtree(repo_dir)
        _safe_extract_tar(main_tar, repo_dir, strip_top_dir=True)
        main_tar.unlink(missing_ok=True)

    url_to_local_dir: dict[str, Path] = {}
    seen_tarballs: dict[str, Path] = {}
    for dep in manifest.get("git_deps", []):
        repo_key = re.sub(r"[^A-Za-z0-9_.-]", "_", dep["repo_key"])
        ref_short = re.sub(r"[^A-Za-z0-9_.-]", "", dep.get("ref", "head"))[:12]
        dep_dir = deps_root / f"{repo_key}-{ref_short}"
        tar_url = dep.get("tarball_url", "")
        if tar_url and not dep_dir.exists():
            url_digest = hashlib.sha256(tar_url.encode("utf-8")).hexdigest()[:12]
            if url_digest in seen_tarballs:
                shutil.copytree(seen_tarballs[url_digest], dep_dir, symlinks=True)
            else:
                dep_tar = downloads_dir / f"dep-{repo_key}-{ref_short}.tar.gz"
                _download_url(tar_url, dep_tar)
                _safe_extract_tar(dep_tar, dep_dir, strip_top_dir=True)
                dep_tar.unlink(missing_ok=True)
                seen_tarballs[url_digest] = dep_dir
        if dep_dir.is_dir():
            for match_url in dep.get("match_urls", []):
                url_to_local_dir[match_url] = dep_dir.resolve()

    if url_to_local_dir or any(deps_root.iterdir()):
        pkg_dir_map = _discover_package_dirs(deps_root)
        rewritten = _rewrite_pubspecs_and_locks(repo_dir, url_to_local_dir, pkg_dir_map)
        print(f"Hydrated workspace dependencies (rewritten_entries={rewritten}).")

    release_assets = manifest.get("release_assets", [])
    if release_assets:
        _stage_release_assets(repo_dir, downloads_dir, release_assets)

    match_cfg = manifest.get("match_repo")
    if isinstance(match_cfg, dict) and match_cfg.get("tarball_url"):
        _stage_match_repo(repo_dir, work_dir, downloads_dir, match_cfg)

    _init_local_git_metadata(
        repo_dir=repo_dir,
        branch=manifest.get("source_branch", "main"),
        commit_count=int(manifest.get("commit_count", 0)),
    )
    _sanitize_cloud_fastfile_and_gradle(repo_dir)

    runtime_env_file = work_dir / "runtime.env"
    env_pairs = {
        "HYDRATED_REPO_DIR": repo_dir.as_posix(),
        "TARGET_LANE": str(manifest.get("target_lane", "")),
        "BUILD_ENV": str(manifest.get("build_env", "prod")),
        "COS_RELEASE_NAME": str(manifest.get("release_name", "")),
        "COS_PREFIX_OVERRIDE": str(manifest.get("cos_prefix", "")),
        "SKIP_MAC_NOTARIZE": "1" if manifest.get("skip_notarize") else "0",
    }
    lines = [f"export {k}={shlex.quote(v)}" for k, v in env_pairs.items() if v != ""]
    runtime_env_file.write_text("\n".join(lines) + "\n", encoding="utf-8")
    _chmod_600(runtime_env_file)

    cos_sts = manifest.get("cos_sts")
    if isinstance(cos_sts, dict) and cos_sts.get("secret_id") and cos_sts.get("secret_key"):
        cos_json_path = work_dir / "runtime_cos.json"
        cos_json_path.write_text(json.dumps(cos_sts), encoding="utf-8")
        _chmod_600(cos_json_path)

    shutil.rmtree(downloads_dir, ignore_errors=True)
    print("Workspace hydration completed cleanly.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
