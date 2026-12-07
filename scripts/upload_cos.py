#!/usr/bin/env python3
"""Zero-dependency Tencent Cloud COS V5 HTTPS Uploader & Presigner (Static Key + STS).

Supports:
1. Uploading private CI logs (`--gzip-log`) in `if: always()` without `coscli` or `pip`.
2. Uploading large build artifacts (APK/AAB/IPA/DMG/ZIP/EXE) via automatic multipart upload.
3. Both short-lived STS credentials (`COS_SESSION_TOKEN` -> `x-cos-security-token`) and
   Protected Environment static keys (`COS_SECRET_ID` / `COS_SECRET_KEY`).
"""

from __future__ import annotations

import argparse
import glob
import gzip
import hashlib
import hmac
import json
import os
import posixpath
import shutil
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from pathlib import Path


def _sha1_hex(data: bytes) -> str:
    return hashlib.sha1(data).hexdigest()


def _hmac_sha1_hex(key: bytes, msg: str) -> str:
    return hmac.new(key, msg.encode("utf-8"), hashlib.sha1).hexdigest()


def _cos_encode(text: str) -> str:
    return urllib.parse.quote(text, safe="-_.~")


def sign_cos_request(
    secret_id: str,
    secret_key: str,
    method: str,
    uri_path: str,
    query_params: dict[str, str],
    headers: dict[str, str],
    expire_seconds: int = 900,
) -> str:
    now = int(time.time())
    key_time = f"{now - 60};{now + expire_seconds}"
    sign_key = _hmac_sha1_hex(secret_key.encode("utf-8"), key_time)

    norm_params = {k.lower(): _cos_encode(str(v)) for k, v in query_params.items()}
    param_keys = sorted(norm_params.keys())
    url_param_list = ";".join(param_keys)
    http_parameters = "&".join(f"{k}={norm_params[k]}" for k in param_keys)

    norm_headers = {k.lower(): _cos_encode(str(v).strip()) for k, v in headers.items()}
    header_keys = sorted(norm_headers.keys())
    header_list = ";".join(header_keys)
    http_headers = "&".join(f"{k}={norm_headers[k]}" for k in header_keys)

    if not uri_path.startswith("/"):
        uri_path = "/" + uri_path

    http_string = f"{method.lower()}\n{uri_path}\n{http_parameters}\n{http_headers}\n"
    string_to_sign = f"sha1\n{key_time}\n{_sha1_hex(http_string.encode('utf-8'))}\n"
    signature = _hmac_sha1_hex(sign_key.encode("utf-8"), string_to_sign)

    return (
        f"q-sign-algorithm=sha1"
        f"&q-ak={secret_id}"
        f"&q-sign-time={key_time}"
        f"&q-key-time={key_time}"
        f"&q-header-list={header_list}"
        f"&q-url-param-list={url_param_list}"
        f"&q-signature={signature}"
    )


def generate_presigned_get_url(
    bucket: str,
    region: str,
    object_key: str,
    secret_id: str,
    secret_key: str,
    session_token: str = "",
    ttl_seconds: int = 3600,
) -> str:
    host = f"{bucket}.cos.{region}.myqcloud.com"
    clean_key = object_key.lstrip("/")
    uri_path = "/" + urllib.parse.quote(clean_key, safe="/-_.~")
    headers = {"Host": host}
    query: dict[str, str] = {}
    if session_token:
        query["x-cos-security-token"] = session_token
    auth = sign_cos_request(
        secret_id=secret_id,
        secret_key=secret_key,
        method="GET",
        uri_path="/" + clean_key,
        query_params=query,
        headers=headers,
        expire_seconds=ttl_seconds,
    )
    qs_parts = [auth]
    if session_token:
        qs_parts.append("x-cos-security-token=" + urllib.parse.quote(session_token, safe=""))
    return f"https://{host}{uri_path}?{'&'.join(qs_parts)}"


class CosHttpClient:
    def __init__(
        self,
        bucket: str,
        region: str,
        secret_id: str,
        secret_key: str,
        session_token: str = "",
    ) -> None:
        self.bucket = bucket.replace("cos://", "").strip("/")
        self.region = region.strip()
        self.secret_id = secret_id.strip()
        self.secret_key = secret_key.strip()
        self.session_token = session_token.strip()
        self.host = f"{self.bucket}.cos.{self.region}.myqcloud.com"

    def _request(
        self,
        method: str,
        object_key: str,
        query: dict[str, str] | None = None,
        body: bytes = b"",
        content_type: str = "application/octet-stream",
        max_attempts: int = 5,
    ) -> tuple[int, dict[str, str], bytes]:
        query = query or {}
        clean_key = object_key.lstrip("/")
        quoted_path = "/" + urllib.parse.quote(clean_key, safe="/-_.~")
        if query:
            qs = "&".join(
                f"{urllib.parse.quote(k, safe='')}"
                + (f"={urllib.parse.quote(str(v), safe='')}" if v != "" else "")
                for k, v in query.items()
            )
            url = f"https://{self.host}{quoted_path}?{qs}"
        else:
            url = f"https://{self.host}{quoted_path}"

        sign_headers = {
            "Host": self.host,
            "Content-Length": str(len(body)),
        }
        req_headers = {
            "Host": self.host,
            "Content-Length": str(len(body)),
            "Content-Type": content_type,
        }
        if self.session_token:
            sign_headers["x-cos-security-token"] = self.session_token
            req_headers["x-cos-security-token"] = self.session_token

        for attempt in range(1, max_attempts + 1):
            auth = sign_cos_request(
                secret_id=self.secret_id,
                secret_key=self.secret_key,
                method=method,
                uri_path="/" + clean_key,
                query_params=query,
                headers=sign_headers,
            )
            req_headers["Authorization"] = auth
            req = urllib.request.Request(url, data=body if method != "GET" else None, headers=req_headers, method=method)
            try:
                with urllib.request.urlopen(req, timeout=120) as resp:
                    resp_headers = {k.lower(): v for k, v in resp.headers.items()}
                    return resp.status, resp_headers, resp.read()
            except urllib.error.HTTPError as err:
                err_body = err.read()
                if attempt == max_attempts or err.code in (400, 403, 404):
                    raise RuntimeError(f"COS HTTP {err.code} on {method} (len={len(err_body)})") from err
                time.sleep(min(4 * attempt, 20))
            except Exception as err:
                if attempt == max_attempts:
                    raise RuntimeError(f"COS network error on {method}: {type(err).__name__}") from err
                time.sleep(min(4 * attempt, 20))
        raise RuntimeError("Unreachable retry loop")

    def upload_file(self, local_path: Path, object_key: str, part_size_mb: int = 32) -> None:
        size = local_path.stat().st_size
        threshold = part_size_mb * 1024 * 1024
        if size <= threshold:
            self._request("PUT", object_key, body=local_path.read_bytes())
            return

        _, _, init_xml = self._request("POST", object_key, query={"uploads": ""})
        root = ET.fromstring(init_xml)
        ns = ""
        if root.tag.startswith("{"):
            ns = root.tag.split("}")[0] + "}"
        upload_id_el = root.find(f"{ns}UploadId")
        if upload_id_el is None or not upload_id_el.text:
            raise RuntimeError("Failed to parse UploadId from COS InitiateMultipartUpload.")
        upload_id = upload_id_el.text.strip()

        etags: list[tuple[int, str]] = []
        try:
            with local_path.open("rb") as fh:
                part_num = 1
                while True:
                    chunk = fh.read(threshold)
                    if not chunk:
                        break
                    _, hdrs, _ = self._request(
                        "PUT",
                        object_key,
                        query={"partNumber": str(part_num), "uploadId": upload_id},
                        body=chunk,
                    )
                    etag = hdrs.get("etag", "").strip()
                    if not etag:
                        raise RuntimeError(f"Missing ETag for part {part_num}")
                    etags.append((part_num, etag))
                    part_num += 1

            complete_parts = ["<CompleteMultipartUpload>"]
            for pnum, etag in etags:
                complete_parts.append(
                    f"<Part><PartNumber>{pnum}</PartNumber><ETag>{etag}</ETag></Part>"
                )
            complete_parts.append("</CompleteMultipartUpload>")
            self._request(
                "POST",
                object_key,
                query={"uploadId": upload_id},
                body="".join(complete_parts).encode("utf-8"),
                content_type="application/xml",
            )
        except Exception:
            try:
                self._request("DELETE", object_key, query={"uploadId": upload_id})
            except Exception:
                pass
            raise


def load_runtime_cos_credentials() -> tuple[str, str, str, str, str]:
    runtime_json = os.environ.get("CI_RUNTIME_COS_JSON", "")
    if runtime_json and Path(runtime_json).is_file():
        data = json.loads(Path(runtime_json).read_text(encoding="utf-8"))
        secret_id = data.get("secret_id") or os.environ.get("COS_SECRET_ID", "")
        secret_key = data.get("secret_key") or os.environ.get("COS_SECRET_KEY", "")
        session_token = data.get("session_token") or os.environ.get("COS_SESSION_TOKEN", "")
        bucket = data.get("bucket") or os.environ.get("COS_BUCKET", "")
        region = data.get("region") or os.environ.get("COS_REGION", "")
    else:
        secret_id = os.environ.get("COS_SECRET_ID", "")
        secret_key = os.environ.get("COS_SECRET_KEY", "")
        session_token = os.environ.get("COS_SESSION_TOKEN", "")
        bucket = os.environ.get("COS_BUCKET", "")
        region = os.environ.get("COS_REGION", "")
    return bucket, region, secret_id, secret_key, session_token


def main() -> int:
    parser = argparse.ArgumentParser(description="Upload files or gzipped private logs to COS.")
    parser.add_argument("--prefix", required=True, help="Target COS key prefix")
    parser.add_argument("--gzip-log", help="Compress specified log file and upload as .log.gz")
    parser.add_argument("--remote-name", help="Override remote filename when using --gzip-log")
    parser.add_argument(
        "--quiet-public",
        action="store_true",
        help="Print only sanitized status code to stdout (safe for public CI console)",
    )
    parser.add_argument("patterns", nargs="*", help="File glob patterns to upload")
    args = parser.parse_args()

    bucket, region, secret_id, secret_key, session_token = load_runtime_cos_credentials()
    if not all([bucket, region, secret_id, secret_key]):
        if args.quiet_public:
            print("[COS-UPLOAD] skipped_missing_credentials")
            return 0
        print("Missing COS credentials (bucket/region/secret_id/secret_key).", file=sys.stderr)
        return 1

    client = CosHttpClient(
        bucket=bucket,
        region=region,
        secret_id=secret_id,
        secret_key=secret_key,
        session_token=session_token,
    )

    clean_prefix = args.prefix.strip("/")
    if args.gzip_log:
        log_path = Path(args.gzip_log)
        if not log_path.is_file():
            if args.quiet_public:
                print("[COS-UPLOAD] skipped_no_private_log")
                return 0
            return 0
        gz_path = log_path.with_suffix(log_path.suffix + ".gz")
        with log_path.open("rb") as src, gzip.open(gz_path, "wb", compresslevel=9) as dst:
            shutil.copyfileobj(src, dst)
        remote_name = args.remote_name or gz_path.name
        key = posixpath.join(clean_prefix, remote_name)
        client.upload_file(gz_path, key)
        gz_path.unlink(missing_ok=True)
        if args.quiet_public:
            print("[COS-UPLOAD] private_log_uploaded -> exit_code=0")
        else:
            print(f"Uploaded log to cos://{client.bucket}/{key}")
        return 0

    matched: list[Path] = []
    seen: set[Path] = set()
    for pat in args.patterns:
        candidates = sorted(glob.glob(pat))
        if not candidates and Path(pat).is_file():
            candidates = [pat]
        for c in candidates:
            p = Path(c)
            if p.is_file() and p.resolve() not in seen:
                seen.add(p.resolve())
                matched.append(p)

    if not matched:
        raise RuntimeError("No files matched upload patterns.")

    for p in matched:
        key = posixpath.join(clean_prefix, p.name)
        client.upload_file(p, key)
        if not args.quiet_public:
            print(f"Uploaded {p.name} -> cos://{client.bucket}/{key}")

    if args.quiet_public:
        print(f"[COS-UPLOAD] uploaded_count={len(matched)} -> exit_code=0")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        if "--quiet-public" in sys.argv:
            print(f"[COS-UPLOAD] failed ({type(exc).__name__}) -> exit_code=1")
        else:
            print(f"COS upload error: {exc}", file=sys.stderr)
        raise SystemExit(1)
