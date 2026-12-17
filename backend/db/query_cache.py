"""
Windows Forensic Toolkit (WFT) DFIR Suite - Fingerprint-Keyed Query & Metadata Cache.

Provides a lightweight, lock-safe in-memory LRU cache (with optional disk persistence
under `<case_dir>/.wft_cache/`) keyed by `(case_duckdb_mtime_ns, size, wal_mtime_ns, wal_size)`.
Automatically invalidates whenever the underlying DuckDB database or WAL changes, and
supports explicit invalidation after pipeline completion or write endpoints.
"""
from __future__ import annotations

import hashlib
import json
import shutil
import threading
from collections import OrderedDict
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

from backend.config import get_case_db_path, get_case_dir

_MAX_CACHE_ENTRIES = 512
_cache_lock = threading.Lock()
_mem_cache: "OrderedDict[Tuple[str, str], Tuple[Tuple[int, int, int, int], Any]]" = OrderedDict()


def db_fingerprint(case_id: str) -> Tuple[int, int, int, int]:
    """Return (db_mtime_ns, db_size, wal_mtime_ns, wal_size) for a case database."""
    try:
        db_path = get_case_db_path(case_id)
        st = db_path.stat()
        db_m, db_s = int(st.st_mtime_ns), int(st.st_size)
    except OSError:
        return (0, 0, 0, 0)

    wal_path = Path(str(db_path) + ".wal")
    try:
        wst = wal_path.stat()
        wal_m, wal_s = int(wst.st_mtime_ns), int(wst.st_size)
    except OSError:
        wal_m, wal_s = 0, 0

    return (db_m, db_s, wal_m, wal_s)


def _persist_path(case_id: str, key: str) -> Path:
    h = hashlib.sha1(key.encode("utf-8", errors="ignore")).hexdigest()
    return get_case_dir(case_id) / ".wft_cache" / f"{h}.json"


def cached(
    case_id: str,
    key: str,
    compute_fn: Callable[[], Any],
    persist: bool = False,
    bypass: bool = False,
) -> Any:
    """
    Return cached result for `(case_id, key)` if the DB fingerprint matches,
    otherwise compute, cache, and return it.
    When `bypass=True` (e.g., while pipeline is running), compute directly without caching.
    """
    if bypass:
        return compute_fn()

    cid_low = str(case_id or "").strip().lower()
    fp = db_fingerprint(case_id)
    if fp == (0, 0, 0, 0):
        return compute_fn()

    cache_k = (cid_low, key)

    with _cache_lock:
        entry = _mem_cache.get(cache_k)
        if entry is not None and entry[0] == fp:
            _mem_cache.move_to_end(cache_k)
            return entry[1]

    if persist:
        p_path = _persist_path(case_id, key)
        if p_path.is_file():
            try:
                raw = json.loads(p_path.read_text(encoding="utf-8"))
                if isinstance(raw, dict) and tuple(raw.get("fp") or ()) == fp and "data" in raw:
                    val = raw["data"]
                    with _cache_lock:
                        _mem_cache[cache_k] = (fp, val)
                        _mem_cache.move_to_end(cache_k)
                        while len(_mem_cache) > _MAX_CACHE_ENTRIES:
                            _mem_cache.popitem(last=False)
                    return val
            except Exception:
                pass

    val = compute_fn()

    # Re-check fingerprint after compute to avoid caching across a concurrent write
    fp_after = db_fingerprint(case_id)
    if fp_after == fp and fp_after != (0, 0, 0, 0):
        with _cache_lock:
            _mem_cache[cache_k] = (fp_after, val)
            _mem_cache.move_to_end(cache_k)
            while len(_mem_cache) > _MAX_CACHE_ENTRIES:
                _mem_cache.popitem(last=False)
        if persist:
            try:
                p_path = _persist_path(case_id, key)
                p_path.parent.mkdir(parents=True, exist_ok=True)
                tmp_path = p_path.with_suffix(".tmp")
                tmp_path.write_text(
                    json.dumps({"fp": list(fp_after), "data": val}, default=str),
                    encoding="utf-8",
                )
                tmp_path.replace(p_path)
            except Exception:
                pass

    return val


def invalidate(case_id: str) -> None:
    """Clear all in-memory and disk-persisted cache entries for `case_id`."""
    cid_low = str(case_id or "").strip().lower()
    with _cache_lock:
        for k in [k for k in _mem_cache.keys() if k[0] == cid_low]:
            _mem_cache.pop(k, None)
    try:
        cache_dir = get_case_dir(case_id) / ".wft_cache"
        if cache_dir.exists():
            shutil.rmtree(cache_dir, ignore_errors=True)
    except Exception:
        pass


def invalidate_all() -> None:
    """Clear all in-memory cache entries."""
    with _cache_lock:
        _mem_cache.clear()


def get_table_types_map(case_id: str, cursor: Any, bypass: bool = False) -> Dict[str, str]:
    """Return `{table_name: table_type}` for all tables/views in `main`, cached per DB fingerprint."""
    def _compute() -> Dict[str, str]:
        rows = cursor.execute(
            "SELECT table_name, table_type FROM information_schema.tables WHERE table_schema = 'main';"
        ).fetchall()
        return {str(r[0]): str(r[1] or "BASE TABLE") for r in rows}

    return cached(case_id, "schema:table_types", _compute, persist=False, bypass=bypass)


def resolve_physical_table(case_id: str, cursor: Any, table_name: str, bypass: bool = False) -> str:
    """
    If a materialized snapshot `mat__<table_name>` exists for a heavy view,
    return that physical table name; otherwise return `table_name`.
    """
    tmap = get_table_types_map(case_id, cursor, bypass=bypass)
    mat_name = f"mat__{table_name}"
    if mat_name in tmap:
        return mat_name
    return table_name


def table_meta(
    case_id: str,
    cursor: Any,
    table_name: str,
    bypass: bool = False,
) -> Tuple[List[str], Dict[str, str], int, bool]:
    """
    Return `(columns, types_by_col_lower, row_count, is_view)` for `table_name`,
    cached per DB fingerprint. Uses `mat__<table>` transparently when available.
    """
    physical = resolve_physical_table(case_id, cursor, table_name, bypass=bypass)

    def _compute() -> Tuple[List[str], Dict[str, str], int, bool]:
        tmap = get_table_types_map(case_id, cursor, bypass=bypass)
        is_view = "VIEW" in str(tmap.get(physical, "BASE TABLE")).upper()
        desc_rows = cursor.execute(f'DESCRIBE "{physical}";').fetchall()
        columns: List[str] = [str(r[0]) for r in desc_rows]
        types_by_col_lower: Dict[str, str] = {str(r[0]).lower(): str(r[1] or "VARCHAR").upper() for r in desc_rows}
        row_count = int(cursor.execute(f'SELECT COUNT(*) FROM "{physical}";').fetchone()[0] or 0)
        return (columns, types_by_col_lower, row_count, is_view)

    return cached(case_id, f"meta:{physical}", _compute, persist=False, bypass=bypass)


def build_smart_search_clauses(
    columns: List[str],
    types_by_col_lower: Dict[str, str],
    term: str,
    escape_like_fn: Callable[[str], str],
) -> Tuple[str, List[str]]:
    """
    Build a type-aware OR search predicate avoiding unnecessary `CAST(col AS VARCHAR)` on non-text columns:
      - VARCHAR/TEXT/STRING columns: direct `"col" ILIKE ? ESCAPE '\\'` (no CAST)
      - TIMESTAMP/DATE/TIME columns: `CAST("col" AS VARCHAR) ILIKE ?` ONLY if term has a digit
      - Numeric columns: `CAST("col" AS VARCHAR) ILIKE ?` ONLY if term is all digits (or numeric chars)
    Falls back to all columns if no VARCHAR columns exist.
    """
    clean = term.strip()
    if not clean or not columns:
        return "", []

    has_digit = any(ch.isdigit() for ch in clean)
    is_numeric = clean.lstrip("-+").replace(".", "", 1).isdigit()
    pattern = f"%{escape_like_fn(clean)}%"

    clauses: List[str] = []
    params: List[str] = []

    for col in columns:
        ctype = types_by_col_lower.get(col.lower(), "VARCHAR").upper()
        if any(t in ctype for t in ("CHAR", "TEXT", "STRING", "JSON", "UUID")):
            clauses.append(f'"{col}" ILIKE ? ESCAPE \'\\\'')
            params.append(pattern)
        elif any(t in ctype for t in ("TIMESTAMP", "DATE", "TIME")):
            if has_digit:
                clauses.append(f'CAST("{col}" AS VARCHAR) ILIKE ? ESCAPE \'\\\'')
                params.append(pattern)
        elif any(t in ctype for t in ("INT", "BIGINT", "SMALLINT", "TINYINT", "HUGEINT", "DOUBLE", "FLOAT", "DECIMAL", "NUMERIC")):
            if is_numeric:
                clauses.append(f'CAST("{col}" AS VARCHAR) ILIKE ? ESCAPE \'\\\'')
                params.append(pattern)
        elif "BOOL" in ctype:
            if clean.lower() in ("true", "false"):
                clauses.append(f'CAST("{col}" AS VARCHAR) ILIKE ? ESCAPE \'\\\'')
                params.append(pattern)

    if not clauses:
        for col in columns:
            clauses.append(f'CAST("{col}" AS VARCHAR) ILIKE ? ESCAPE \'\\\'')
            params.append(pattern)

    return f"({' OR '.join(clauses)})", params
