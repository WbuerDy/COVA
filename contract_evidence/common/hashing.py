"""Exact SHA-256 primitives for bytes, text and local files."""
import hashlib
from pathlib import Path


def bytes_digest(data):
    return hashlib.sha256(data).hexdigest()


def text_digest(value):
    return bytes_digest(value if isinstance(value, bytes) else value.encode())


def file_digest(path):
    return bytes_digest(Path(path).read_bytes())


def stream_digest(path, *, chunk_size=8 * 1024 * 1024, open_file=None):
    checksum = hashlib.sha256()
    # Callers that used Path.open retain that I/O boundary through its bound method.
    with (open(path, 'rb') if open_file is None else open_file('rb')) as stream:
        for block in iter(lambda: stream.read(chunk_size), b''):
            checksum.update(block)
    return checksum.hexdigest()
