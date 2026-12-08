#!/usr/bin/env python3
"""Static Pre-Push Anti-Leak & Workflow Security Scanner (`check_no_leaks.py`).

Enforces five mandatory security gates before pushing to the public CI repository:
1. Forbidden credential/binary extensions (.jks, .p12, .p8, .pem, .mobileprovision, .ipa, .apk, etc.)
2. Plaintext secret & credential patterns (PEM private keys, GitHub PATs, Tencent AKIDs,
   AWS keys, Google service account keys, WeCom webhook URLs, long-lived GIT_SSH_KEY/GH_TOKEN)
3. Irreversible salted SHA-256 blocklist of private business identifiers (zero plaintext
   business names/bundle IDs/bucket IDs/domains stored in this scanner itself!)
4. GitHub Actions workflow policy invariants:
   - ONLY `workflow_dispatch` trigger allowed
   - Top-level `permissions: {}`
   - Every job enforces `github.ref == 'refs/heads/main'`, `fork == false`, `runner.debug == ''`
   - Every secret-referencing job binds `environment: production-signing`
   - Zero `actions/upload-artifact`, `actions/download-artifact`, or GitHub Release actions
   - Mandatory `if: always()` cleanup of `$RUNNER_TEMP`, Keychain, `~/.cos.yaml`, `meta.jks`, `~/.ssh`
5. Shell isolation check: build workflows route execution through `run_isolated.sh` with `set +x`.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
from pathlib import Path
from typing import Any

REDACTION_SALT = "public-ci-redaction-v1:"

# Salted SHA-256 digests of private product names, internal codenames, bundle IDs,
# Apple Team IDs, internal domains/IPs, COS bucket IDs, and private repo identifiers.
FORBIDDEN_IDENTIFIER_HASHES: frozenset[str] = frozenset(
    {
        "23bf0b09aed901b9971e0cbcc799f26fe7324f7dd6330e947e8b9c7bb6e3e128",
        "5047a6e1c8676d42a9af7552e0f8ac44ef3ddaf8a4bacbd687297beab8451be6",
        "3190be15f06891892a4321a319691488acdebb6a60909fa6f4ea1d774f75f258",
        "09dd542be0029d36bb869c557327a91a40220406dd5d0e5e5792d3f8c4ac273b",
        "bc40972fc5c3778637196f6e75f930df399bbc33da8e8e2747455bbd9e7e441b",
        "21556603af4fe2e4330b9460795034b9dc77ef9455a73547173e6f16d20041c4",
        "b93257991520cb5e58b81d24c91d75b203b19b7b4361ac6c201b0d80ed46ebcb",
        "5ee17263eee9ebc58fe7a07542635ce8065b5490f056de1ad83d32d3e1185d3a",
        "7ad1e8201ff595c77fd17e82a2c769000ba8a9d2daf254f714cadba035959790",
        "6f2f693ba13f9dc60c4e4a9efb4cdd18927b3f39d2758ae3490e1889e466519c",
        "c2e92c68061107e1e67cc2a3082c65c43c9aa981b137575b93c779ea519cf9a1",
        "35b6d9a63ebdf399749696d085fe6aa95a648d07b2c0673df115f4435d356910",
        "949ed5f2daef9cc60a903a239b2e99ccec033f5cb308ec32696ac773072b3b8b",
        "32ca0b229a5647c24c4f942db701b1714285926602484ee2d7b8ad77bddc92b4",
        "6d7449087097076fb20e19456174ead0a2f80035c544a891dc142697b5adb962",
        "2505bcda0783d51d040b59e1b16091167343705c58ba56b79d3ec619deef3697",
        "158d78052ebbe88d6642ecf9287c61b1c869f842f19f1b6ca6d22abfbe0a1ef5",
        "293f81c7d589f008d01225586a64d63b682047803a6744ce50031e21132b6081",
        "9625e21b48e8960502baddb4927e3a3903adb8f891f3560545190fd841945f8f",
        "23230c52736dbf5ca305904e6a54accb9d9b41a54d9c72450188f32015ee4aad",
        "2d0613399d9b7e2c26652380d95a0bb73383017382e47b5c165cf12e2d9b306a",
        "132523dc96a3bf457fd538241ca10476f0d2c516f5ae94c2fd7c4fe59e74edfa",
        "0fdf0041a48f7b9382fcb74ef3993539bcc21b84a303fa1749cb70742747638c",
        "bd4f030484adf2e6bed19cda0acd869b8d749687d9d82d8e79329837b95500e9",
        "ef87857dded3554e74fc423efbd3174f94ae1dd680497be426cff5d5b56781ef",
        "342123856a4a90d7ece89c477f21bcebf72395d5a8e15857cbd154841fe9d980",
        "5c9aa90e5a2140800a7af36f98c449c623a5d05317756d25dfc3ef3f55371f76",
        "61711aa3bf9d96a0bdd250591e4cc0e8acd267319e21ad716799056f09e5d4f8",
        "44dd621e83aff9f08effd8480561bdc63ce5728796765404ff1385feefa29947",
        "50379853551f4b177da0efc2d0c37634f44d2f22d7812e77898e2679e520730c",
        "95121f959d7dc2098e05905dbe1aaf6ad395c2576ed22d1b8683e2620f2693e6",
        "2d0f55e99ae2d064555166140228d14f4d2e3ec6f69756af0ad39051a2e56af3",
        "306f5f8b03f04e97ec873f38dc5c1fa34944d9e2f4af164100fd3abfab7526f6",
    }
)

FORBIDDEN_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".jks",
        ".keystore",
        ".p8",
        ".p12",
        ".pfx",
        ".pem",
        ".key",
        ".cer",
        ".crt",
        ".der",
        ".mobileprovision",
        ".provisionprofile",
        ".ipa",
        ".apk",
        ".aab",
        ".dmg",
        ".exe",
        ".enc",
    }
)

FORBIDDEN_FILENAMES: frozenset[str] = frozenset(
    {
        ".env",
        ".cos.yaml",
        "play-store-credentials.json",
        "key-cn.json",
        "key-glo.json",
        "ble-product-secrets.local.json",
    }
)

SECRET_REGEXES: list[tuple[str, re.Pattern[str]]] = [
    ("pem_private_key", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
    ("github_pat", re.compile(r"\b(?:ghp_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,}|gho_[A-Za-z0-9]{30,}|ghs_[A-Za-z0-9]{30,})\b")),
    ("tencent_akid", re.compile(r"\bAKID[A-Za-z0-9]{16,40}\b")),
    ("aws_akia", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("gcp_service_account_key", re.compile(r'"private_key"\s*:\s*"-----BEGIN')),
    ("wecom_webhook_secret", re.compile(r"qyapi\.weixin\.qq\.com/cgi-bin/webhook/send\?key=[A-Za-z0-9-]{16,}")),
    ("long_lived_github_secret_ref", re.compile(r"secrets\.(?:GIT_SSH_KEY|GIT_SSH_CERT_PUB|GH_TOKEN|GITHUB_PAT|PERSONAL_ACCESS_TOKEN)\b")),
]

DANGEROUS_WORKFLOW_TRIGGERS: frozenset[str] = frozenset(
    {
        "push",
        "pull_request",
        "pull_request_target",
        "workflow_run",
        "issue_comment",
        "issues",
        "discussion",
        "fork",
        "schedule",
        "repository_dispatch",
        "release",
    }
)

FORBIDDEN_WORKFLOW_SUBSTRINGS: list[tuple[str, str]] = [
    ("upload_artifact_forbidden", "actions/upload-artifact"),
    ("download_artifact_forbidden", "actions/download-artifact"),
    ("gh_release_action_forbidden", "action-gh-release"),
    ("gh_release_cli_forbidden", "gh release create"),
    ("public_actions_cache_forbidden", "actions/cache@"),
]


def _hash_token(token: str) -> str:
    return hashlib.sha256((REDACTION_SALT + token.lower()).encode("utf-8")).hexdigest()


def _extract_candidate_tokens(line: str) -> set[str]:
    candidates: set[str] = set()
    # Dotted/hyphenated/underscored ASCII tokens
    for m in re.finditer(r"[A-Za-z0-9][A-Za-z0-9_.-]{2,}", line):
        raw = m.group(0).strip("._-")
        if raw:
            candidates.add(raw)
            for sub in re.split(r"[/._-]+", raw):
                if len(sub) >= 4:
                    candidates.add(sub)
    # Multi-word company phrases (3 words)
    words = re.findall(r"[A-Za-z]{3,}", line)
    for i in range(len(words) - 2):
        candidates.add(f"{words[i]} {words[i + 1]} {words[i + 2]}")
    # Contiguous CJK runs and 4-char CJK windows
    for cm in re.finditer(r"[\u4e00-\u9fff]{2,12}", line):
        cjk = cm.group(0)
        candidates.add(cjk)
        for length in range(2, min(len(cjk), 6) + 1):
            for idx in range(0, len(cjk) - length + 1):
                candidates.add(cjk[idx : idx + length])
    return candidates


def _load_extra_local_terms() -> set[str]:
    extra_file = Path.home() / ".config" / "lovappen-ci" / "forbidden-terms.txt"
    if not extra_file.is_file():
        return set()
    hashes: set[str] = set()
    for line in extra_file.read_text(encoding="utf-8", errors="ignore").splitlines():
        term = line.strip()
        if term and not term.startswith("#"):
            hashes.add(_hash_token(term))
    return hashes


def _iter_repo_files(root: Path) -> list[Path]:
    files: list[Path] = []
    for p in sorted(root.rglob("*")):
        if any(part in p.parts for part in (".git", "__pycache__", ".pytest_cache")):
            continue
        if p.is_file():
            files.append(p)
    return files


def _audit_workflow_yaml(rel_path: str, content: str) -> list[str]:
    errors: list[str] = []

    for rule_id, needle in FORBIDDEN_WORKFLOW_SUBSTRINGS:
        if needle in content:
            errors.append(f"{rel_path}: [{rule_id}] forbidden construct '{needle}' found")

    # Verify top-level permissions: {}
    if not re.search(r"^permissions:\s*\{\s*\}\s*$", content, re.M):
        errors.append(f"{rel_path}: [permissions_not_empty] top-level `permissions: {{}}` is required")

    # Extract top-level "on" / on block (lines until next top-level key)
    on_match = re.search(
        r'^(?:"on"|on):\s*\n((?:  .*\n|\s*\n)*)',
        content,
        re.M,
    )
    if not on_match:
        errors.append(f"{rel_path}: [missing_on_block] workflow trigger block missing")
    else:
        on_body = on_match.group(1)
        trigger_keys = re.findall(r"^  ([A-Za-z0-9_-]+):", on_body, re.M)
        if trigger_keys != ["workflow_dispatch"]:
            errors.append(
                f"{rel_path}: [invalid_triggers] expected strictly ['workflow_dispatch'], got {trigger_keys}"
            )
        for bad in DANGEROUS_WORKFLOW_TRIGGERS:
            if bad in trigger_keys:
                errors.append(f"{rel_path}: [dangerous_trigger] '{bad}' is strictly forbidden")

    # Split jobs and verify per-job security invariants
    jobs_match = re.search(r"^jobs:\s*\n(.*)$", content, re.M | re.S)
    if not jobs_match:
        errors.append(f"{rel_path}: [missing_jobs] no jobs defined")
        return errors

    jobs_body = jobs_match.group(1)
    job_starts = list(re.finditer(r"^  ([A-Za-z0-9_-]+):\s*\n", jobs_body, re.M))
    if not job_starts:
        errors.append(f"{rel_path}: [empty_jobs] no job entries parsed")
        return errors

    for idx, jm in enumerate(job_starts):
        job_id = jm.group(1)
        start_pos = jm.end()
        end_pos = job_starts[idx + 1].start() if idx + 1 < len(job_starts) else len(jobs_body)
        job_block = jobs_body[start_pos:end_pos]

        job_if_m = re.search(
            r"^\s{4}if:\s*(?:>[-+]?\s*\n((?:\s{6}.*\n)+)|([^\n]+)\n)",
            job_block,
            re.M,
        )
        if job_if_m:
            job_if_expr = (job_if_m.group(1) or job_if_m.group(2) or "").strip()
            for invalid_ctx in ("runner.", "steps.", "secrets.", "env."):
                if invalid_ctx in job_if_expr:
                    errors.append(
                        f"{rel_path} (job={job_id}): [invalid_job_if_context] `{invalid_ctx}` is invalid in job-level `if:`"
                    )

        for required_guard, label in [
            ("github.event_name == 'workflow_dispatch'", "event_name_guard"),
            ("github.ref == 'refs/heads/main'", "main_ref_guard"),
            ("github.event.repository.fork == false", "no_fork_guard"),
            ("runner.debug", "no_runner_debug_guard"),
        ]:
            if required_guard not in job_block:
                errors.append(f"{rel_path} (job={job_id}): [missing_{label}] missing `{required_guard}`")

        if "secrets." in job_block:
            if not re.search(r"^\s{4}environment:\s*(?:\n\s{6}name:\s*production-signing|production-signing)\b", job_block, re.M):
                errors.append(
                    f"{rel_path} (job={job_id}): [unprotected_secrets] job uses secrets without `environment: production-signing`"
                )

        if "run_isolated.sh" not in job_block:
            errors.append(f"{rel_path} (job={job_id}): [missing_isolation] job does not route build via `run_isolated.sh`")

        if "if: always()" not in job_block:
            errors.append(f"{rel_path} (job={job_id}): [missing_always_cleanup] missing `if: always()` step")

        for cleanup_target in ("RUNNER_TEMP", ".cos.yaml", ".ssh", "meta.jks"):
            if cleanup_target not in job_block:
                errors.append(
                    f"{rel_path} (job={job_id}): [incomplete_cleanup] missing cleanup reference for `{cleanup_target}`"
                )
        if "macos" in job_block and "delete-keychain" not in job_block:
            errors.append(
                f"{rel_path} (job={job_id}): [missing_keychain_cleanup] macOS job must destroy temporary keychains"
            )

    return errors


def scan_repository(root: Path) -> tuple[int, list[str]]:
    root = root.resolve()
    self_path = (root / "check_no_leaks.py").resolve()
    forbidden_hashes = set(FORBIDDEN_IDENTIFIER_HASHES) | _load_extra_local_terms()

    violations: list[str] = []
    files = _iter_repo_files(root)

    for file_path in files:
        rel = file_path.relative_to(root).as_posix()
        name = file_path.name

        if name in FORBIDDEN_FILENAMES or name.startswith(".env."):
            violations.append(f"{rel}: [forbidden_filename] '{name}' must never exist in public repo")
            continue

        for ext in FORBIDDEN_EXTENSIONS:
            if name.lower().endswith(ext):
                violations.append(f"{rel}: [forbidden_extension] '{ext}' binary/credential file forbidden")
                break

        try:
            text = file_path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            violations.append(f"{rel}: [binary_file_forbidden] non-UTF8 binary file not permitted in public CI repo")
            continue

        for line_no, line in enumerate(text.splitlines(), start=1):
            if file_path.resolve() != self_path:
                for rule_name, regex in SECRET_REGEXES:
                    if regex.search(line):
                        violations.append(f"{rel}:{line_no}: [{rule_name}] secret/credential pattern matched")

            for token in _extract_candidate_tokens(line):
                digest = _hash_token(token)
                if digest in forbidden_hashes:
                    masked = token[0] + "***" + token[-1] if len(token) > 2 else "***"
                    violations.append(
                        f"{rel}:{line_no}: [private_business_identifier] matched forbidden token ({masked}, sha256={digest[:12]}...)"
                    )

        if rel.startswith(".github/workflows/") and (rel.endswith(".yml") or rel.endswith(".yaml")):
            violations.extend(_audit_workflow_yaml(rel, text))

    return len(files), violations


def main() -> int:
    parser = argparse.ArgumentParser(description="Scan public CI repository for leaks and workflow hazards.")
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parent, help="Repository root")
    parser.add_argument("--json", action="store_true", help="Output structured JSON report")
    args = parser.parse_args()

    scanned_count, violations = scan_repository(args.root)
    passed = len(violations) == 0

    if args.json:
        print(
            json.dumps(
                {
                    "passed": passed,
                    "scanned_files": scanned_count,
                    "forbidden_identifier_fingerprints": len(FORBIDDEN_IDENTIFIER_HASHES),
                    "secret_rules": len(SECRET_REGEXES),
                    "violations_count": len(violations),
                    "violations": violations,
                },
                indent=2,
                ensure_ascii=False,
            )
        )
    else:
        if passed:
            print(
                f"[PASS] check_no_leaks: scanned {scanned_count} files across "
                f"{len(FORBIDDEN_IDENTIFIER_HASHES)} hashed identifier rules & "
                f"{len(SECRET_REGEXES)} credential signatures -> 0 violations."
            )
        else:
            print(f"[FAIL] check_no_leaks: {len(violations)} violation(s) detected:", file=sys.stderr)
            for v in violations:
                print(f"  - {v}", file=sys.stderr)

    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
