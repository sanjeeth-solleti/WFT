"""
Thread-safe process-wide SHA-256 file hash cache keyed by (normalized_path, size, mtime_ns).
Eliminates redundant full-file hashing across enrichment, keyword search, data carver,
bulk_extractor carved inventory, OCR, and VSS extraction.
"""
import hashlib
import os
import threading
from collections import OrderedDict
from pathlib import Path
from typing import Optional, Tuple, Union

_LOCK = threading.Lock()
_MAX_ENTRIES = 250_000
_CACHE: "OrderedDict[Tuple[str, int, int], str]" = OrderedDict()


def _make_key(
    path: Union[str, Path],
    size: Optional[int] = None,
    mtime_ns: Optional[int] = None,
) -> Optional[Tuple[str, int, int]]:
    try:
        p_str = os.path.normcase(os.path.abspath(str(path)))
        if size is None or mtime_ns is None:
            st = os.stat(p_str)
            size = int(st.st_size)
            mtime_ns = int(st.st_mtime_ns)
        return (p_str, int(size), int(mtime_ns))
    except OSError:
        return None


def get(
    path: Union[str, Path],
    size: Optional[int] = None,
    mtime_ns: Optional[int] = None,
) -> Optional[str]:
    key = _make_key(path, size=size, mtime_ns=mtime_ns)
    if key is None:
        return None
    with _LOCK:
        val = _CACHE.get(key)
        if val is not None:
            _CACHE.move_to_end(key)
        return val


def put(
    path: Union[str, Path],
    digest: str,
    size: Optional[int] = None,
    mtime_ns: Optional[int] = None,
) -> None:
    if not digest:
        return
    key = _make_key(path, size=size, mtime_ns=mtime_ns)
    if key is None:
        return
    with _LOCK:
        _CACHE[key] = digest
        _CACHE.move_to_end(key)
        while len(_CACHE) > _MAX_ENTRIES:
            _CACHE.popitem(last=False)


def sha256_file(path: Union[str, Path], chunk_size: int = 1024 * 1024) -> Optional[str]:
    """Compute (or return cached) lowercase SHA-256 hex digest for a file. Returns None on OSError."""
    key = _make_key(path)
    if key is None:
        return None
    with _LOCK:
        cached = _CACHE.get(key)
        if cached is not None:
            _CACHE.move_to_end(key)
            return cached

    digest = hashlib.sha256()
    try:
        with open(key[0], "rb") as fh:
            while True:
                chunk = fh.read(chunk_size)
                if not chunk:
                    break
                digest.update(chunk)
        hex_digest = digest.hexdigest()
    except OSError:
        return None

    with _LOCK:
        _CACHE[key] = hex_digest
        _CACHE.move_to_end(key)
        while len(_CACHE) > _MAX_ENTRIES:
            _CACHE.popitem(last=False)
    return hex_digest


def clear() -> None:
    with _LOCK:
        _CACHE.clear()
