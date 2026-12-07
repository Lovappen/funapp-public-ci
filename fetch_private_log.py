#!/usr/bin/env python3
"""Local Private CI Log Fetcher & Inspector (`fetch_private_log.py`).

Locates, downloads, and decompresses `run-<run_id>-attempt-<N>-<platform>.log.gz`
from private Tencent Cloud COS (`ci-logs/...`) by GitHub Actions `run_id` (or
`--latest`), supporting stage slicing (`--stage`), tailing (`--tail`), regex
filtering (`--grep`), and safe `0600` local extraction outside the repository.

Zero third-party Python dependencies (uses `scripts/upload_cos.py`).
"""

from __future__ import annotations

import argparse
import datetime as dt
import gzip
import json
import os
import re
import stat
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR / "scripts"))

from upload_cos import CosHttpClient, load_runtime_cos_credentials  # noqa: E402

LOG_KEY_RE = re.compile(
    r"^(?P<prefix>.+)/run-(?P<run_id>\d+)-attempt-(?P<attempt>\d+)-(?P<platform>[A-Za-z0-9_-]+)\.log\.gz$"
)
STAGE_BLOCK_RE = re.compile(
    r"^={20,}\n\[PRIVATE-STAGE-START\] stage=(?P<stage>[A-Za-z0-9_-]+)[^\n]*\n={20,}\n"
    r"(?P<body>.*?)"
    r"^\[PRIVATE-STAGE-END\] stage=(?P=stage)[^\n]*$",
    re.M | re.S,
)


def resolve_cos_credentials(
    bucket_arg: str = "",
    region_arg: str = "",
) -> tuple[str, str, str, str, str]:
    bucket, region, sid, skey, token = load_runtime_cos_credentials()
    bucket = bucket_arg or bucket
    region = region_arg or region

    if not (sid and skey and bucket):
        cos_yaml = Path.home() / ".cos.yaml"
        if cos_yaml.is_file():
            txt = cos_yaml.read_text(encoding="utf-8", errors="ignore")
            sid = sid or (re.search(r"secretid:\s*(\S+)", txt) or [None, ""])[1]
            skey = skey or (re.search(r"secretkey:\s*(\S+)", txt) or [None, ""])[1]
            tok_m = re.search(r"sessiontoken:\s*(\S*)", txt)
            if tok_m and not token:
                token = tok_m.group(1).strip("'\"")
            bucket = bucket or (re.search(r"-\s*name:\s*(\S+)", txt) or [None, ""])[1]
            region = region or (re.search(r"region:\s*(\S+)", txt) or [None, ""])[1]

    clean_bucket = bucket.replace("cos://", "").strip("/")
    return clean_bucket, (region or "ap-guangzhou").strip(), sid.strip(), skey.strip(), token.strip()


def resolve_latest_run_id(public_ci_repo: str) -> str:
    if not public_ci_repo:
        raise RuntimeError("--latest requires --public-ci-repo <Owner/Repo> or PUBLIC_CI_REPO.")
    proc = subprocess.run(
        [
            "gh",
            "run",
            "list",
            "--repo",
            public_ci_repo,
            "--limit",
            "1",
            "--json",
            "databaseId",
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    items = json.loads(proc.stdout or "[]")
    if not items or not items[0].get("databaseId"):
        raise RuntimeError(f"No workflow runs found in {public_ci_repo}.")
    return str(items[0]["databaseId"])


def list_cos_objects_with_prefix(client: CosHttpClient, prefix: str) -> list[dict[str, Any]]:
    clean_prefix = prefix.strip("/") + "/" if prefix.strip("/") else ""
    marker = ""
    results: list[dict[str, Any]] = []

    while True:
        query: dict[str, str] = {"prefix": clean_prefix, "max-keys": "1000"}
        if marker:
            query["marker"] = marker
        _, _, xml_bytes = client._request("GET", "", query=query)
        root = ET.fromstring(xml_bytes)
        ns = root.tag.split("}")[0] + "}" if root.tag.startswith("{") else ""

        last_key = ""
        for item in root.findall(f"{ns}Contents"):
            key_el = item.find(f"{ns}Key")
            size_el = item.find(f"{ns}Size")
            mod_el = item.find(f"{ns}LastModified")
            if key_el is None or not key_el.text:
                continue
            last_key = key_el.text
            results.append(
                {
                    "key": last_key,
                    "size": int(size_el.text) if (size_el is not None and size_el.text) else 0,
                    "last_modified": mod_el.text if (mod_el is not None and mod_el.text) else "",
                }
            )

        trunc_el = root.find(f"{ns}IsTruncated")
        is_truncated = trunc_el is not None and (trunc_el.text or "").strip().lower() == "true"
        if not is_truncated:
            break
        next_marker_el = root.find(f"{ns}NextMarker")
        marker = (
            next_marker_el.text.strip()
            if (next_marker_el is not None and next_marker_el.text)
            else last_key
        )
        if not marker:
            break

    return results


def match_run_log_entries(
    objects: list[dict[str, Any]],
    run_id: str,
    attempt: int | None = None,
    platform: str = "",
) -> list[dict[str, Any]]:
    matched: list[dict[str, Any]] = []
    target_run = str(run_id).strip()

    for obj in objects:
        m = LOG_KEY_RE.match(obj["key"])
        if not m or m.group("run_id") != target_run:
            continue
        att_num = int(m.group("attempt"))
        plat = m.group("platform")
        if attempt is not None and att_num != attempt:
            continue
        if platform and plat.lower() != platform.lower():
            continue
        matched.append(
            {
                **obj,
                "run_id": target_run,
                "attempt": att_num,
                "platform": plat,
            }
        )

    if not matched:
        return []

    if attempt is None:
        max_attempt = max(item["attempt"] for item in matched)
        matched = [item for item in matched if item["attempt"] == max_attempt]

    return sorted(matched, key=lambda x: (x["attempt"], x["platform"], x["key"]))


def infer_run_dates_via_gh(public_ci_repo: str, run_id: str) -> list[str]:
    if not public_ci_repo:
        return []
    proc = subprocess.run(
        ["gh", "api", f"repos/{public_ci_repo}/actions/runs/{run_id}", "-q", ".created_at"],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0 or not proc.stdout.strip():
        return []
    m = re.match(r"^(\d{4}-\d{2}-\d{2})", proc.stdout.strip())
    if not m:
        return []
    d0 = dt.date.fromisoformat(m.group(1))
    d1 = d0 + dt.timedelta(days=1)
    return [d0.isoformat(), d1.isoformat()]


def find_logs_in_cos(
    client: CosHttpClient,
    run_id: str,
    log_root: str = "ci-logs",
    date_hints: list[str] | None = None,
    attempt: int | None = None,
    platform: str = "",
) -> list[dict[str, Any]]:
    clean_root = log_root.strip("/")
    for d_hint in date_hints or []:
        if not d_hint:
            continue
        candidate_objects: list[dict[str, Any]] = []
        for sub in ("mobile", "desktop"):
            candidate_objects.extend(
                list_cos_objects_with_prefix(client, f"{clean_root}/{sub}/{d_hint}")
            )
        hits = match_run_log_entries(candidate_objects, run_id, attempt=attempt, platform=platform)
        if hits:
            return hits

    all_objects = list_cos_objects_with_prefix(client, clean_root)
    return match_run_log_entries(all_objects, run_id, attempt=attempt, platform=platform)


def filter_log_text(
    text: str,
    stage: str = "",
    grep_pattern: str = "",
    context_lines: int = 2,
    tail_lines: int = 0,
) -> str:
    output = text

    if stage:
        extracted: list[str] = []
        for m in STAGE_BLOCK_RE.finditer(output):
            if m.group("stage") == stage:
                extracted.append(m.group(0))
        if not extracted:
            return f"[fetch_private_log] stage '{stage}' not found in log.\n"
        output = "\n\n".join(extracted) + "\n"

    if grep_pattern:
        regex = re.compile(grep_pattern)
        lines = output.splitlines()
        keep_indices: set[int] = set()
        for idx, line in enumerate(lines):
            if regex.search(line):
                start = max(0, idx - context_lines)
                end = min(len(lines), idx + context_lines + 1)
                keep_indices.update(range(start, end))
        if not keep_indices:
            return f"[fetch_private_log] pattern '{grep_pattern}' had 0 matches.\n"
        rendered: list[str] = []
        prev = -2
        for idx in sorted(keep_indices):
            if prev >= 0 and idx > prev + 1:
                rendered.append("...")
            rendered.append(f"{idx + 1}: {lines[idx]}")
            prev = idx
        output = "\n".join(rendered) + "\n"

    if tail_lines > 0:
        lines = output.splitlines()
        output = "\n".join(lines[-tail_lines:]) + ("\n" if lines else "")

    return output


def save_decompressed_log(out_dir: Path, filename: str, content: bytes) -> Path:
    out_dir.mkdir(parents=True, exist_ok=True)
    out_dir.chmod(stat.S_IRWXU)
    out_path = out_dir / filename
    out_path.write_bytes(content)
    out_path.chmod(stat.S_IRUSR | stat.S_IWUSR)
    return out_path


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Download and inspect gzipped private CI logs from Tencent Cloud COS by run_id."
    )
    parser.add_argument("run_id_pos", nargs="?", default="", help="GitHub Actions numeric run_id")
    parser.add_argument("--run-id", default="", help="GitHub Actions numeric run_id")
    parser.add_argument(
        "--latest",
        action="store_true",
        help="Automatically resolve the latest run_id from --public-ci-repo via `gh run list`",
    )
    parser.add_argument(
        "--public-ci-repo",
        default=os.environ.get("PUBLIC_CI_REPO", ""),
        help="Owner/Repo of public CI (used with --latest and fast UTC date lookup)",
    )
    parser.add_argument("--attempt", type=int, default=None, help="Specific run_attempt (defaults to latest attempt)")
    parser.add_argument("--platform", default="", help="Filter platform (android|ios|macos|windows)")
    parser.add_argument("--date", default="", help="Optional UTC date hint YYYY-MM-DD for fast lookup")
    parser.add_argument("--log-prefix", default="ci-logs", help="Root COS prefix for private logs (default: ci-logs)")
    parser.add_argument("--bucket", default="", help="Override COS_BUCKET")
    parser.add_argument("--region", default="", help="Override COS_REGION")
    parser.add_argument("--stage", default="", help="Extract only a specific run_isolated.sh stage block")
    parser.add_argument("--grep", default="", help="Filter log lines by regular expression")
    parser.add_argument("-C", "--context", type=int, default=2, help="Context lines around --grep matches")
    parser.add_argument("--tail", type=int, default=0, help="Print only the last N lines")
    parser.add_argument("--list-only", action="store_true", help="List matched remote COS objects without downloading")
    parser.add_argument(
        "--save",
        action="store_true",
        help="Save decompressed .log file(s) under --out-dir (mode 0600)",
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=None,
        help="Directory for saved logs (defaults to /tmp/ci-private-logs/<run_id>)",
    )
    parser.add_argument("--pager", action="store_true", help="Pipe output through $PAGER / less -R")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    run_id = (args.run_id or args.run_id_pos).strip()
    if not run_id and args.latest:
        run_id = resolve_latest_run_id(args.public_ci_repo)
    if not run_id or not run_id.isdigit():
        raise SystemExit("Provide a numeric <run_id> (or pass --latest with --public-ci-repo).")

    bucket, region, sid, skey, token = resolve_cos_credentials(args.bucket, args.region)
    if not all([bucket, region, sid, skey]):
        raise SystemExit(
            "Missing COS credentials. Set COS_BUCKET/COS_REGION/COS_SECRET_ID/COS_SECRET_KEY or configure ~/.cos.yaml."
        )

    client = CosHttpClient(
        bucket=bucket,
        region=region,
        secret_id=sid,
        secret_key=skey,
        session_token=token,
    )

    date_hints = [args.date] if args.date else infer_run_dates_via_gh(args.public_ci_repo, run_id)
    entries = find_logs_in_cos(
        client=client,
        run_id=run_id,
        log_root=args.log_prefix,
        date_hints=date_hints,
        attempt=args.attempt,
        platform=args.platform,
    )
    if not entries:
        print(f"No private logs found in COS for run_id={run_id}.", file=sys.stderr)
        return 1

    if args.list_only:
        print(json.dumps(entries, indent=2, ensure_ascii=False))
        return 0

    save_dir = args.out_dir or (Path("/tmp/ci-private-logs") / run_id)
    resolved_save = save_dir.resolve()
    if resolved_save == SCRIPT_DIR or SCRIPT_DIR in resolved_save.parents:
        raise SystemExit("Refusing to write private logs inside the public CI repository tree.")

    rendered_chunks: list[str] = []
    for entry in entries:
        _, _, gz_bytes = client._request("GET", entry["key"])
        raw_bytes = gzip.decompress(gz_bytes)
        text = raw_bytes.decode("utf-8", errors="replace")

        saved_note = ""
        if args.save or args.out_dir is not None:
            plain_name = Path(entry["key"]).name.removesuffix(".gz")
            saved_path = save_decompressed_log(save_dir, plain_name, raw_bytes)
            saved_note = f" saved={saved_path}"

        header = (
            f"##### [PRIVATE-LOG] run_id={entry['run_id']} "
            f"attempt={entry['attempt']} platform={entry['platform']} "
            f"key={entry['key']} bytes={len(raw_bytes)}{saved_note} #####\n"
        )
        body = filter_log_text(
            text=text,
            stage=args.stage,
            grep_pattern=args.grep,
            context_lines=args.context,
            tail_lines=args.tail,
        )
        rendered_chunks.append(header + body)

    full_output = "\n".join(rendered_chunks)
    if args.pager and sys.stdout.isatty():
        pager_cmd = os.environ.get("PAGER", "less -R")
        subprocess.run(pager_cmd, shell=True, input=full_output.encode("utf-8"), check=False)
    else:
        sys.stdout.write(full_output)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
