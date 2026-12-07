#!/usr/bin/env python3
"""Local Tencent Cloud CAM Least-Privilege Policy Renderer (`render_cam_policy.py`).

Generates ready-to-paste Tencent Cloud CAM v2.0 JSON policies for:
- `dispatcher` (default): Release machine sub-account running `dispatch.py --issue-cos-sts`
  and `fetch_private_log.py` (grants `sts:GetFederationToken` + prefix-scoped COS actions
  required by CAM's sub-account x STS intersection model, plus explicit governance denies).
- `log-reader`: Read-only developer sub-account that can ONLY list and download
  `ci-logs/*` via `fetch_private_log.py`.

Refuses to write rendered policies inside the public CI repository tree so real
bucket/APPID identifiers are never committed.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]


def parse_bucket_appid(bucket: str) -> tuple[str, str]:
    clean = bucket.replace("cos://", "").strip("/")
    m = re.match(r"^([a-z0-9][a-z0-9-]*)-(\d{8,12})$", clean)
    if not m:
        raise ValueError(
            f"Bucket '{bucket}' must match '<name>-<APPID>' (for example 'mybucket-1250000000')."
        )
    return clean, m.group(2)


def discover_mobile_prefix_from_repo(source_dir: Path | None) -> str | None:
    if not source_dir:
        return None
    pub_sh = source_dir.resolve() / "distribute" / "publish.sh"
    if not pub_sh.is_file():
        return None
    txt = pub_sh.read_text(encoding="utf-8", errors="ignore")
    m = re.search(r'^COS_PREFIX="([^"]+)"', txt, re.M)
    return m.group(1).strip("/") if m else None


def build_cam_policy(
    bucket: str,
    region: str,
    artifact_prefixes: list[str],
    mode: str = "dispatcher",
    sts_caller_ips: list[str] | None = None,
) -> dict[str, Any]:
    clean_bucket, appid = parse_bucket_appid(bucket)
    bucket_arn_base = f"qcs::cos:{region}:uid/{appid}:{clean_bucket}"

    norm_artifact_prefixes = []
    for p in artifact_prefixes:
        cp = p.strip("/")
        if cp and cp not in norm_artifact_prefixes:
            norm_artifact_prefixes.append(cp)

    if mode == "log-reader":
        return {
            "version": "2.0",
            "statement": [
                {
                    "sid": "AllowListCiLogsPrefixOnly",
                    "effect": "allow",
                    "action": ["name/cos:GetBucket"],
                    "resource": [f"{bucket_arn_base}/*"],
                    "condition": {
                        "string_like": {
                            "cos:prefix": ["ci-logs/*"],
                        }
                    },
                },
                {
                    "sid": "AllowReadPrivateCiLogsOnly",
                    "effect": "allow",
                    "action": [
                        "name/cos:GetObject",
                        "name/cos:HeadObject",
                    ],
                    "resource": [f"{bucket_arn_base}/ci-logs/*"],
                },
            ],
        }

    all_list_prefixes = ["ci-logs/*", "ci-snapshots/*"] + [
        f"{p}/*" for p in norm_artifact_prefixes
    ]
    sts_stmt: dict[str, Any] = {
        "sid": "AllowIssueShortLivedFederationToken",
        "effect": "allow",
        "action": ["name/sts:GetFederationToken"],
        "resource": ["*"],
    }
    if sts_caller_ips:
        sts_stmt["condition"] = {"ip_equal": {"qcs:ip": sts_caller_ips}}

    statements: list[dict[str, Any]] = [
        sts_stmt,
        {
            "sid": "AllowListScopedPrefixesOnly",
            "effect": "allow",
            "action": ["name/cos:GetBucket"],
            "resource": [f"{bucket_arn_base}/*"],
            "condition": {
                "string_like": {
                    "cos:prefix": all_list_prefixes,
                }
            },
        },
        {
            "sid": "AllowReadAndWritePrivateCiLogs",
            "effect": "allow",
            "action": [
                "name/cos:GetObject",
                "name/cos:HeadObject",
                "name/cos:PutObject",
                "name/cos:InitiateMultipartUpload",
                "name/cos:UploadPart",
                "name/cos:CompleteMultipartUpload",
                "name/cos:AbortMultipartUpload",
                "name/cos:ListParts",
            ],
            "resource": [f"{bucket_arn_base}/ci-logs/*"],
        },
        {
            "sid": "AllowEphemeralEncryptedSourceSnapshots",
            "effect": "allow",
            "action": [
                "name/cos:PutObject",
                "name/cos:GetObject",
                "name/cos:HeadObject",
                "name/cos:InitiateMultipartUpload",
                "name/cos:UploadPart",
                "name/cos:CompleteMultipartUpload",
                "name/cos:AbortMultipartUpload",
                "name/cos:ListParts",
            ],
            "resource": [f"{bucket_arn_base}/ci-snapshots/*"],
        },
    ]

    if norm_artifact_prefixes:
        statements.append(
            {
                "sid": "AllowArtifactPublishViaStsIntersection",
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
                "resource": [f"{bucket_arn_base}/{p}/*" for p in norm_artifact_prefixes],
            }
        )

    statements.append(
        {
            "sid": "ExplicitlyDenyBucketGovernanceAndAclMutation",
            "effect": "deny",
            "action": [
                "name/cos:DeleteBucket",
                "name/cos:PutBucket*",
                "name/cos:PutObjectACL",
                "name/cos:DeleteBucketPolicy",
                "name/cos:DeleteBucketReplication",
                "name/cos:DeleteBucketWebsite",
            ],
            "resource": ["*"],
        }
    )

    return {
        "version": "2.0",
        "statement": statements,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Render least-privilege Tencent Cloud CAM JSON policy.")
    parser.add_argument("--bucket", required=True, help="COS bucket name including -<APPID>")
    parser.add_argument("--region", default="ap-guangzhou", help="COS region (default: ap-guangzhou)")
    parser.add_argument(
        "--mode",
        choices=["dispatcher", "log-reader"],
        default="dispatcher",
        help="dispatcher (STS + artifact prefixes + log read) or log-reader (ci-logs read-only)",
    )
    parser.add_argument(
        "--source-dir",
        type=Path,
        default=None,
        help="Optional private mobile repo path to auto-detect distribute/publish.sh COS_PREFIX",
    )
    parser.add_argument(
        "--prefix",
        action="append",
        default=[],
        help="Artifact COS prefix to allow (repeatable; defaults include 'pc')",
    )
    parser.add_argument(
        "--sts-ip",
        action="append",
        default=[],
        help="Optional egress IP/CIDR allowlist for sts:GetFederationToken (repeatable)",
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=None,
        help="Optional output file path (must be outside the public CI repo)",
    )
    args = parser.parse_args(argv)

    prefixes = ["pc"]
    detected = discover_mobile_prefix_from_repo(args.source_dir)
    if detected:
        prefixes.append(detected)
    prefixes.extend(args.prefix)

    policy = build_cam_policy(
        bucket=args.bucket,
        region=args.region,
        artifact_prefixes=prefixes,
        mode=args.mode,
        sts_caller_ips=args.sts_ip or None,
    )
    rendered = json.dumps(policy, indent=2, ensure_ascii=False) + "\n"

    if args.out is not None:
        out_resolved = args.out.resolve()
        if out_resolved == REPO_ROOT or REPO_ROOT in out_resolved.parents:
            raise SystemExit("Refusing to write rendered CAM policy with real bucket IDs inside public CI repo.")
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(rendered, encoding="utf-8")
        args.out.chmod(0o600)
        print(f"Wrote rendered CAM policy (mode 0600) to {out_resolved}", file=sys.stderr)
    else:
        sys.stdout.write(rendered)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
