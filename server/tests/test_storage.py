import os, sys, tempfile
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
import pytest
import storage


def roundtrip(store):
    storage.put_text(store, "traces/ab/x.jsonl.gz", "hello\n")
    assert storage.get_text(store, "traces/ab/x.jsonl.gz") == "hello\n"
    store.copy("traces/ab/x.jsonl.gz", "traces/cd/y.jsonl.gz")
    assert storage.get_text(store, "traces/cd/y.jsonl.gz") == "hello\n"
    store.delete("traces/ab/x.jsonl.gz")
    store.delete("traces/cd/y.jsonl.gz")


def test_local():
    s = storage.LocalStore(tempfile.mkdtemp())
    roundtrip(s)
    with pytest.raises(ValueError):
        s.put("../escape", b"x")


def test_s3():
    moto = pytest.importorskip("moto")
    import boto3
    os.environ.update(AWS_ACCESS_KEY_ID="x", AWS_SECRET_ACCESS_KEY="x", AWS_DEFAULT_REGION="us-east-1")
    with moto.mock_aws():
        boto3.client("s3").create_bucket(Bucket="cp-test")
        roundtrip(storage.S3Store("cp-test", "commontraces"))
        # A public file can be taken down, so copies of it are kept for minutes. A draft's never are.
        s = storage.S3Store("cp-test", "commontraces")
        head = lambda key: s.s3.head_object(Bucket="cp-test", Key="commontraces/" + key)
        storage.put_text(s, "drafts/a.jsonl.gz", "hello\n")
        assert head("drafts/a.jsonl.gz")["CacheControl"] == "private, no-store"
        s.copy("drafts/a.jsonl.gz", "traces/ab/a.jsonl.gz")
        pub = head("traces/ab/a.jsonl.gz")
        assert pub["CacheControl"] == "public, max-age=300"
        assert (pub["ContentType"], pub["ContentEncoding"]) == ("application/x-ndjson; charset=utf-8", "gzip")
        s.copy("traces/ab/a.jsonl.gz", "drafts/b.jsonl.gz")  # hidden again
        assert head("drafts/b.jsonl.gz")["CacheControl"] == "private, no-store"
        import io
        s.put_file("exports/index.jsonl.gz", io.BytesIO(b"x"), "application/gzip")
        assert head("exports/index.jsonl.gz")["CacheControl"] == "public, max-age=300"
