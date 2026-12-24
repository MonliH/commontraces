"""Where trace files live: a local folder by default, or any S3-compatible bucket
(AWS S3, Cloudflare R2, Supabase Storage) when CP_BUCKET is set.

The database only holds metadata and a search index; trace bodies are objects,
gzipped. Drafts live under drafts/ with a random key; published traces move to
traces/ keyed by content hash. With CP_PUBLIC_URL set, browsers read published
traces straight from the bucket, and with any bucket they read drafts from it
through short-lived signed links, so trace files never pass through the server
on their way out.
"""
from __future__ import annotations

import gzip
import os
from pathlib import Path


def cache_control(key: str) -> str:
    """How long a copy of a file may be kept on its way to a reader. What's public can be taken
    down again, so no copy outlives that by more than five minutes. The rest is nobody else's."""
    return "public, max-age=300" if key.startswith(("traces/", "exports/")) else "private, no-store"


class LocalStore:
    def __init__(self, root: str):
        self.root = Path(root)

    def _path(self, key: str) -> Path:
        p = (self.root / key).resolve()
        if self.root.resolve() not in p.parents:
            raise ValueError("bad key")
        return p

    def put(self, key: str, data: bytes, content_type: str | None = None, content_encoding: str | None = None):
        p = self._path(key)
        p.parent.mkdir(parents=True, exist_ok=True)
        tmp = p.with_suffix(p.suffix + ".tmp")
        tmp.write_bytes(data)
        tmp.replace(p)

    def put_file(self, key: str, f, content_type: str | None = None):
        """Like put, from an open file, so a big export never sits in memory."""
        import shutil
        p = self._path(key)
        p.parent.mkdir(parents=True, exist_ok=True)
        tmp = p.with_suffix(p.suffix + ".tmp")
        with open(tmp, "wb") as out:
            shutil.copyfileobj(f, out)
        tmp.replace(p)

    def get(self, key: str) -> bytes:
        return self._path(key).read_bytes()

    def delete(self, key: str):
        self._path(key).unlink(missing_ok=True)

    def copy(self, src: str, dst: str):
        self.put(dst, self.get(src))


class S3Store:
    def __init__(self, bucket: str, prefix: str = "", endpoint_url: str | None = None, region: str | None = None):
        import boto3  # optional dependency
        from botocore.config import Config

        self.bucket, self.prefix = bucket, prefix.strip("/")
        # SigV4 always: R2 needs it, and it makes the bucket enforce the signed upload size.
        self.s3 = boto3.client("s3", endpoint_url=endpoint_url or None, region_name=region or ("auto" if endpoint_url else None),
                               config=Config(signature_version="s3v4"))

    def _k(self, key: str) -> str:
        return f"{self.prefix}/{key}" if self.prefix else key

    def put(self, key: str, data: bytes, content_type: str | None = None, content_encoding: str | None = None):
        extra = {"CacheControl": cache_control(key)}
        if content_type:
            extra["ContentType"] = content_type
        if content_encoding:
            extra["ContentEncoding"] = content_encoding
        self.s3.put_object(Bucket=self.bucket, Key=self._k(key), Body=data, **extra)

    def put_file(self, key: str, f, content_type: str | None = None):
        """Like put, from an open file, in parts, so a big export never sits in memory."""
        self.s3.upload_fileobj(f, self.bucket, self._k(key),
                               ExtraArgs={"CacheControl": cache_control(key), **({"ContentType": content_type} if content_type else {})})

    def get(self, key: str) -> bytes:
        return self.s3.get_object(Bucket=self.bucket, Key=self._k(key))["Body"].read()

    def delete(self, key: str):
        self.s3.delete_object(Bucket=self.bucket, Key=self._k(key))

    def presign_put(self, key: str, length: int, content_type: str, expires: int = 600) -> str:
        """A short-lived URL the browser can PUT one file to, so uploads skip the server."""
        return self.s3.generate_presigned_url(
            "put_object", ExpiresIn=expires,
            Params={"Bucket": self.bucket, "Key": self._k(key), "ContentLength": length, "ContentType": content_type})

    def presign_get(self, key: str, filename: str | None = None, expires: int = 600) -> str:
        """A short-lived URL to read one private file (a draft) straight from the bucket."""
        params = {"Bucket": self.bucket, "Key": self._k(key)}
        if filename:
            params["ResponseContentDisposition"] = f'attachment; filename="{filename}"'
        return self.s3.generate_presigned_url("get_object", ExpiresIn=expires, Params=params)

    def sweep(self, prefix: str, older_than: float) -> int:
        """Delete what's under prefix and older than that many seconds. Returns how many."""
        from datetime import datetime, timedelta, timezone
        cutoff = datetime.now(timezone.utc) - timedelta(seconds=older_than)
        n = 0
        for page in self.s3.get_paginator("list_objects_v2").paginate(Bucket=self.bucket, Prefix=self._k(prefix)):
            for o in page.get("Contents", []):
                if o["LastModified"] < cutoff:
                    self.s3.delete_object(Bucket=self.bucket, Key=o["Key"])
                    n += 1
        return n

    def size(self, key: str) -> int:
        return self.s3.head_object(Bucket=self.bucket, Key=self._k(key))["ContentLength"]

    def copy(self, src: str, dst: str):
        # Server-side copy: the bytes never leave the bucket. A copy keeps the old file's headers
        # unless all of them are given again, and a draft's aren't right for a public trace.
        old = self.s3.head_object(Bucket=self.bucket, Key=self._k(src))
        self.s3.copy_object(Bucket=self.bucket, Key=self._k(dst), CopySource={"Bucket": self.bucket, "Key": self._k(src)},
                            MetadataDirective="REPLACE", CacheControl=cache_control(dst), Metadata=old.get("Metadata") or {},
                            **{k: old[k] for k in ("ContentType", "ContentEncoding") if old.get(k)})


def from_env(default_root: str):
    bucket = os.environ.get("CP_BUCKET")
    if bucket:
        return S3Store(bucket, os.environ.get("CP_BUCKET_PREFIX", ""), os.environ.get("CP_S3_ENDPOINT"),
                       os.environ.get("CP_S3_REGION"))
    return LocalStore(os.environ.get("CP_DATA_DIR", default_root))


def put_text(store, key: str, text: str):
    # Stored gzipped with Content-Encoding set, so browsers fetching it from the
    # bucket get plain JSONL back.
    store.put(key, gzip.compress(text.encode(), mtime=0), "application/x-ndjson; charset=utf-8", "gzip")


def get_text(store, key: str) -> str:
    return gzip.decompress(store.get(key)).decode()
