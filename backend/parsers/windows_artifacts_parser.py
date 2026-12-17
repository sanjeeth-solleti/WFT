"""
Windows Artifacts Parser (Hosts, Defender MPLog, PCA, Sticky Notes, Firewall Log,
WMI Persistence, Notepad TabState, BITS Jobs, RDP Bitmap Cache).
"""
from __future__ import annotations

import re
import sqlite3
import struct
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from backend.parsers.base_parser import BaseParser

_MAX_ARTIFACT_READ_BYTES = 256 * 1024 * 1024
_CHUNK_BYTES = 4 * 1024 * 1024
_ASCII_STR_RE = re.compile(rb"[\x20-\x7e]{4,}")
_UTF16LE_STR_RE = re.compile(rb"(?:[\x20-\x7e\t\r\n]\x00){4,}")
_BITS_URL_RE = re.compile(r"(?:https?|ftp)://[^\s\"'<>|]{4,512}", re.IGNORECASE)
_BITS_PATH_RE = re.compile(r"(?:[A-Za-z]:\\[^\s\"'<>|*?\x00-\x1f]{3,260}|\\\\[A-Za-z0-9._-]+\\[^\s\"'<>|*?\x00-\x1f]{2,260})")
_WMI_MARKERS: Tuple[str, ...] = (
    "__EventFilter",
    "CommandLineEventConsumer",
    "ActiveScriptEventConsumer",
    "__FilterToConsumerBinding",
)

_DEFENDER_KW_RE = re.compile(
    r"(threat|detection|detected|quarantin|remediat|exclusion|malware|suspicious|behavior:|sdn query|ems detection)",
    re.IGNORECASE,
)
_DEFENDER_TS_RE = re.compile(r"^\s*(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?)")
_DEFENDER_THREAT_RE = re.compile(
    r"((?:Trojan|Backdoor|Behavior|HackTool|Ransom|Exploit|PUA|Virus|Worm|TrojanDownloader|VirTool):[\w./!-]+)"
)
_DEFENDER_PATH_RE = re.compile(r'([A-Za-z]:\\[^\s"|]+)')

_STICKY_ID_RE = re.compile(r"\\id=[0-9a-fA-F-]+\s*")

_DEFAULT_FIREWALL_FIELDS = [
    "date",
    "time",
    "action",
    "protocol",
    "src-ip",
    "dst-ip",
    "src-port",
    "dst-port",
    "size",
    "tcpflags",
    "tcpsyn",
    "tcpack",
    "tcpwin",
    "icmptype",
    "icmpcode",
    "info",
    "path",
]


def _read_text(p: Path, max_bytes: int = 64 * 1024 * 1024) -> str:
    with open(p, "rb") as fh:
        raw = fh.read(max_bytes)
    if not raw:
        return ""
    sample = raw[:200]
    has_odd_nuls = any(sample[i] == 0 for i in range(1, len(sample), 2))
    if raw.startswith(b"\xff\xfe") or has_odd_nuls:
        text = raw.decode("utf-16-le", errors="replace")
    else:
        text = raw.decode("utf-8", errors="replace")
    return text.lstrip("\ufeff")


def _ticks_to_iso(val: Any) -> Optional[str]:
    if isinstance(val, int) and val > 10**15:
        try:
            dt = datetime(1970, 1, 1, tzinfo=timezone.utc) + timedelta(
                microseconds=(val - 621355968000000000) // 10
            )
            return dt.isoformat()
        except Exception:
            return None
    return None


class WindowsArtifactsParser(BaseParser):
    """Parses staged Windows OS forensic artifacts: hosts, Defender MPLog, PCA, Sticky Notes, Firewall logs."""

    def _safe_source_file(self, p: Path) -> str:
        try:
            return self.resolve_evidence_path(p)
        except Exception:
            return p.name

    def parse_hosts(self) -> int:
        records: List[Dict[str, Any]] = []
        folder = self.staging_dir / "HostsFile"
        if not folder.is_dir():
            return 0
        try:
            for p in sorted(folder.rglob("*")):
                if not p.is_file():
                    continue
                try:
                    src = self._safe_source_file(p)
                    text = _read_text(p)
                    for idx, raw_line in enumerate(text.splitlines(), start=1):
                        line = raw_line.split("#", 1)[0].strip()
                        if not line:
                            continue
                        parts = line.split()
                        if len(parts) < 2:
                            continue
                        ip = parts[0]
                        hostname = parts[1]
                        aliases = " ".join(parts[2:]) if len(parts) > 2 else None
                        is_loopback = ip in ("127.0.0.1", "::1", "0.0.0.0")
                        is_suspicious = (not is_loopback) and (hostname.lower() != "localhost")
                        records.append(
                            {
                                "ip_address": ip,
                                "hostname": hostname,
                                "aliases": aliases,
                                "line_number": idx,
                                "is_loopback": is_loopback,
                                "is_suspicious": is_suspicious,
                                "source_file": src,
                            }
                        )
                except Exception as ex:
                    self._log(f"parse_hosts failed on {p}: {ex}", "WARNING")
        except Exception as ex:
            self._log(f"parse_hosts failed: {ex}", "WARNING")
            return 0

        if not records:
            return 0
        return self.insert_records(
            table_name="parsed_hosts_entries",
            records=records,
            artifact_id="hosts_file",
            category="OPERATING SYSTEM",
            display_name="Hosts File Entries",
            source_tool="WindowsArtifactsParser",
        )

    def parse_defender_mplog(self) -> int:
        records: List[Dict[str, Any]] = []
        folder = self.staging_dir / "Defender"
        if not folder.is_dir():
            return 0
        max_rows = 200_000
        try:
            for p in sorted(folder.rglob("*")):
                if not p.is_file():
                    continue
                low_name = p.name.lower()
                if not (low_name.startswith("mplog") or low_name.startswith("mpdetection")):
                    continue
                try:
                    src = self._safe_source_file(p)
                    text = _read_text(p)
                    for idx, raw_line in enumerate(text.splitlines(), start=1):
                        if len(records) >= max_rows:
                            break
                        kw_m = _DEFENDER_KW_RE.search(raw_line)
                        if not kw_m:
                            continue
                        ts_m = _DEFENDER_TS_RE.search(raw_line)
                        thr_m = _DEFENDER_THREAT_RE.search(raw_line)
                        fp_m = _DEFENDER_PATH_RE.search(raw_line)
                        records.append(
                            {
                                "timestamp_raw": ts_m.group(1) if ts_m else None,
                                "event_type": kw_m.group(1).lower(),
                                "threat_name": thr_m.group(1) if thr_m else None,
                                "file_path": fp_m.group(1) if fp_m else None,
                                "message": raw_line[:2000],
                                "line_number": idx,
                                "source_file": src,
                            }
                        )
                except Exception as ex:
                    self._log(f"parse_defender_mplog failed on {p}: {ex}", "WARNING")
                if len(records) >= max_rows:
                    break
        except Exception as ex:
            self._log(f"parse_defender_mplog failed: {ex}", "WARNING")
            return 0

        if not records:
            return 0
        return self.insert_records(
            table_name="parsed_defender_mplog",
            records=records,
            artifact_id="defender_mplog",
            category="OPERATING SYSTEM",
            display_name="Defender MPLog Events",
            source_tool="WindowsArtifactsParser",
        )

    def parse_pca(self) -> int:
        records: List[Dict[str, Any]] = []
        folder = self.staging_dir / "PCA"
        if not folder.is_dir():
            return 0
        try:
            for p in sorted(folder.rglob("*")):
                if not p.is_file():
                    continue
                low_name = p.name.lower()
                is_app_launch = low_name == "pcaapplaunchdic.txt"
                is_general_db = low_name.startswith("pcageneraldb") and low_name.endswith(".txt")
                if not (is_app_launch or is_general_db):
                    continue
                try:
                    src = self._safe_source_file(p)
                    text = _read_text(p)
                    for idx, raw_line in enumerate(text.splitlines(), start=1):
                        line = raw_line.strip()
                        if not line:
                            continue
                        if is_app_launch:
                            if "|" in line:
                                exe_p, ts_raw = line.split("|", 1)
                            else:
                                exe_p, ts_raw = line, None
                            records.append(
                                {
                                    "executable_path": exe_p.strip(),
                                    "timestamp_raw": ts_raw.strip() if ts_raw is not None else None,
                                    "record_type": "AppLaunchDic",
                                    "extra": None,
                                    "line_number": idx,
                                    "source_file": src,
                                }
                            )
                        else:
                            fields = line.split("|")
                            ts_raw = fields[0].strip() if len(fields) > 0 else None
                            f1 = fields[1].strip() if len(fields) > 1 else ""
                            exe_p = fields[2].strip() if len(fields) > 2 else line
                            extra = "|".join(fields[3:]).strip() if len(fields) > 3 else None
                            records.append(
                                {
                                    "executable_path": exe_p,
                                    "timestamp_raw": ts_raw,
                                    "record_type": f"GeneralDb:{f1}",
                                    "extra": extra or None,
                                    "line_number": idx,
                                    "source_file": src,
                                }
                            )
                except Exception as ex:
                    self._log(f"parse_pca failed on {p}: {ex}", "WARNING")
        except Exception as ex:
            self._log(f"parse_pca failed: {ex}", "WARNING")
            return 0

        if not records:
            return 0
        return self.insert_records(
            table_name="parsed_pca_launches",
            records=records,
            artifact_id="pca_launches",
            category="OPERATING SYSTEM",
            display_name="Program Compatibility Assistant (PCA)",
            source_tool="WindowsArtifactsParser",
        )

    def parse_sticky_notes(self) -> int:
        records: List[Dict[str, Any]] = []
        folder = self.staging_dir / "StickyNotes"
        if not folder.is_dir():
            return 0
        try:
            for p in sorted(folder.rglob("*")):
                if not p.is_file() or p.name.lower() != "plum.sqlite":
                    continue
                conn: Optional[sqlite3.Connection] = None
                try:
                    src = self._safe_source_file(p)
                    rel_parts = p.relative_to(folder).parts
                    user_name = rel_parts[0] if len(rel_parts) >= 2 else "Default"
                    conn = sqlite3.connect(f"file:{p.as_posix()}?mode=ro&immutable=1", uri=True)
                    cur = conn.cursor()
                    for text_val, created_val, updated_val in cur.execute(
                        "SELECT Text, CreatedAt, UpdatedAt FROM Note"
                    ):
                        clean_text = _STICKY_ID_RE.sub("", text_val or "")
                        records.append(
                            {
                                "user_name": user_name,
                                "note_text": clean_text,
                                "created_utc": _ticks_to_iso(created_val),
                                "updated_utc": _ticks_to_iso(updated_val),
                                "source_file": src,
                            }
                        )
                except Exception as ex:
                    self._log(f"parse_sticky_notes failed on {p}: {ex}", "WARNING")
                finally:
                    if conn is not None:
                        try:
                            conn.close()
                        except Exception:
                            pass
        except Exception as ex:
            self._log(f"parse_sticky_notes failed: {ex}", "WARNING")
            return 0

        if not records:
            return 0
        return self.insert_records(
            table_name="parsed_sticky_notes",
            records=records,
            artifact_id="sticky_notes",
            category="OPERATING SYSTEM",
            display_name="Sticky Notes",
            source_tool="WindowsArtifactsParser",
        )

    def parse_firewall_log(self) -> int:
        records: List[Dict[str, Any]] = []
        folder = self.staging_dir / "WebLogs"
        if not folder.is_dir():
            return 0
        max_rows = 500_000
        try:
            for p in sorted(folder.rglob("*")):
                if not p.is_file() or not p.name.lower().startswith("pfirewall"):
                    continue
                try:
                    src = self._safe_source_file(p)
                    text = _read_text(p)
                    fields = list(_DEFAULT_FIREWALL_FIELDS)
                    for idx, raw_line in enumerate(text.splitlines(), start=1):
                        if len(records) >= max_rows:
                            break
                        line = raw_line.strip()
                        if not line:
                            continue
                        if line.startswith("#"):
                            if line.lower().startswith("#fields:"):
                                hdr = line.split(":", 1)[1].strip().split()
                                if hdr:
                                    fields = [f.lower() for f in hdr]
                            continue
                        tokens = line.split()
                        if not tokens:
                            continue
                        row_map = dict(zip(fields, tokens))
                        date_s = row_map.get("date", "")
                        time_s = row_map.get("time", "")
                        ts_raw = f"{date_s} {time_s}".strip() or None
                        records.append(
                            {
                                "timestamp_raw": ts_raw,
                                "action": row_map.get("action"),
                                "protocol": row_map.get("protocol"),
                                "src_ip": row_map.get("src-ip"),
                                "dst_ip": row_map.get("dst-ip"),
                                "src_port": row_map.get("src-port"),
                                "dst_port": row_map.get("dst-port"),
                                "path": row_map.get("path"),
                                "line_number": idx,
                                "source_file": src,
                            }
                        )
                except Exception as ex:
                    self._log(f"parse_firewall_log failed on {p}: {ex}", "WARNING")
                if len(records) >= max_rows:
                    break
        except Exception as ex:
            self._log(f"parse_firewall_log failed: {ex}", "WARNING")
            return 0

        if not records:
            return 0
        return self.insert_records(
            table_name="parsed_firewall_log",
            records=records,
            artifact_id="firewall_log",
            category="OPERATING SYSTEM",
            display_name="Windows Firewall Log",
            source_tool="WindowsArtifactsParser",
        )

    @staticmethod
    def _extract_ascii_and_utf16_strings(buf: bytes, min_len: int = 4, max_items: int = 80) -> List[str]:
        out: List[str] = []
        seen: Set[str] = set()
        for m in _UTF16LE_STR_RE.finditer(buf):
            try:
                s = m.group(0).decode("utf-16-le", errors="ignore").strip()
            except Exception:
                continue
            if len(s) >= min_len and s not in seen:
                seen.add(s)
                out.append(s)
                if len(out) >= max_items:
                    return out
        for m in _ASCII_STR_RE.finditer(buf):
            s = m.group(0).decode("ascii", errors="ignore").strip()
            if len(s) >= min_len and s not in seen:
                seen.add(s)
                out.append(s)
                if len(out) >= max_items:
                    return out
        return out

    def parse_wmi_persistence(self) -> int:
        records: List[Dict[str, Any]] = []
        folder = self.staging_dir / "WBEM"
        if not folder.is_dir():
            return 0
        max_rows = 10_000
        patterns: List[Tuple[str, bytes]] = []
        for cls_name in _WMI_MARKERS:
            patterns.append((cls_name, cls_name.encode("ascii")))
            patterns.append((cls_name, cls_name.encode("utf-16-le")))
        try:
            for p in sorted(folder.rglob("*")):
                if not p.is_file() or p.name.lower() != "objects.data":
                    continue
                try:
                    src = self._safe_source_file(p)
                    seen_offsets: Set[Tuple[str, int]] = set()
                    overlap = 4096
                    bytes_read = 0
                    prev_tail = b""
                    with open(p, "rb") as fh:
                        while bytes_read < _MAX_ARTIFACT_READ_BYTES and len(records) < max_rows:
                            chunk = fh.read(min(_CHUNK_BYTES, _MAX_ARTIFACT_READ_BYTES - bytes_read))
                            if not chunk:
                                break
                            buf = prev_tail + chunk
                            base_off = bytes_read - len(prev_tail)
                            for cls_name, needle in patterns:
                                start = 0
                                while len(records) < max_rows:
                                    idx = buf.find(needle, start)
                                    if idx < 0:
                                        break
                                    abs_off = base_off + idx
                                    bucket = (cls_name, abs_off // 256)
                                    if bucket not in seen_offsets:
                                        seen_offsets.add(bucket)
                                        win_s = max(0, idx - 2048)
                                        win_e = min(len(buf), idx + len(needle) + 2048)
                                        strs = self._extract_ascii_and_utf16_strings(buf[win_s:win_e], min_len=4, max_items=40)
                                        records.append(
                                            {
                                                "indicator_class": cls_name,
                                                "file_offset": abs_off,
                                                "extracted_strings": " | ".join(strs)[:4000],
                                                "source_file": src,
                                            }
                                        )
                                    start = idx + len(needle)
                            bytes_read += len(chunk)
                            prev_tail = buf[-overlap:] if len(buf) > overlap else buf
                except Exception as ex:
                    self._log(f"parse_wmi_persistence failed on {p}: {ex}", "WARNING")
        except Exception as ex:
            self._log(f"parse_wmi_persistence failed: {ex}", "WARNING")
            return 0

        if not records:
            return 0
        return self.insert_records(
            table_name="parsed_wmi_persistence",
            records=records,
            artifact_id="os_wmi_persistence",
            category="OPERATING SYSTEM",
            display_name="WMI Persistence (OBJECTS.DATA)",
            source_tool="WindowsArtifactsParser",
        )

    def parse_notepad_tabstate(self) -> int:
        records: List[Dict[str, Any]] = []
        folder = self.staging_dir / "NotepadTabState"
        if not folder.is_dir():
            return 0
        try:
            for p in sorted(folder.rglob("*")):
                if not p.is_file() or p.suffix.lower() != ".bin":
                    continue
                try:
                    src = self._safe_source_file(p)
                    rel_parts = p.relative_to(folder).parts
                    user_name = rel_parts[0] if len(rel_parts) >= 2 else "Default"
                    st = p.stat()
                    mtime_iso = datetime.fromtimestamp(st.st_mtime, tz=timezone.utc).isoformat()
                    runs: List[str] = []
                    total_chars = 0
                    bytes_read = 0
                    with open(p, "rb") as fh:
                        while bytes_read < _MAX_ARTIFACT_READ_BYTES and total_chars < 16384:
                            chunk = fh.read(min(_CHUNK_BYTES, _MAX_ARTIFACT_READ_BYTES - bytes_read))
                            if not chunk:
                                break
                            bytes_read += len(chunk)
                            for m in _UTF16LE_STR_RE.finditer(chunk):
                                s = m.group(0).decode("utf-16-le", errors="ignore").strip()
                                if len(s) >= 4:
                                    runs.append(s)
                                    total_chars += len(s)
                                    if total_chars >= 16384:
                                        break
                    if not runs:
                        continue
                    records.append(
                        {
                            "user": user_name,
                            "file_name": p.name,
                            "file_mtime_utc": mtime_iso,
                            "text_content": "\n".join(runs)[:16384],
                            "source_file": src,
                        }
                    )
                except Exception as ex:
                    self._log(f"parse_notepad_tabstate failed on {p}: {ex}", "WARNING")
        except Exception as ex:
            self._log(f"parse_notepad_tabstate failed: {ex}", "WARNING")
            return 0

        if not records:
            return 0
        return self.insert_records(
            table_name="parsed_notepad_tabstate",
            records=records,
            artifact_id="os_notepad_tabstate",
            category="OPERATING SYSTEM",
            display_name="Windows 11 Notepad TabState",
            source_tool="WindowsArtifactsParser",
        )

    def parse_bits_jobs(self) -> int:
        records: List[Dict[str, Any]] = []
        folder = self.staging_dir / "BITS"
        if not folder.is_dir():
            return 0
        max_rows = 50_000
        try:
            for p in sorted(folder.rglob("*")):
                if not p.is_file() or not p.name.lower().startswith("qmgr"):
                    continue
                try:
                    src = self._safe_source_file(p)
                    seen_vals: Set[Tuple[str, str]] = set()
                    overlap = 2048
                    bytes_read = 0
                    prev_tail = b""
                    with open(p, "rb") as fh:
                        while bytes_read < _MAX_ARTIFACT_READ_BYTES and len(records) < max_rows:
                            chunk = fh.read(min(_CHUNK_BYTES, _MAX_ARTIFACT_READ_BYTES - bytes_read))
                            if not chunk:
                                break
                            buf = prev_tail + chunk
                            decoded_pieces: List[str] = []
                            for m in _UTF16LE_STR_RE.finditer(buf):
                                s = m.group(0).decode("utf-16-le", errors="ignore")
                                if len(s) >= 6:
                                    decoded_pieces.append(s)
                            for m in _ASCII_STR_RE.finditer(buf):
                                s = m.group(0).decode("ascii", errors="ignore")
                                if len(s) >= 6:
                                    decoded_pieces.append(s)
                            for txt in decoded_pieces:
                                for um in _BITS_URL_RE.finditer(txt):
                                    val = um.group(0).strip()
                                    k = ("url", val)
                                    if k not in seen_vals and len(records) < max_rows:
                                        seen_vals.add(k)
                                        records.append(
                                            {
                                                "entry_type": "url",
                                                "value": val,
                                                "file_name": p.name,
                                                "source_file": src,
                                            }
                                        )
                                for pm in _BITS_PATH_RE.finditer(txt):
                                    val = pm.group(0).strip()
                                    k = ("local_path", val)
                                    if k not in seen_vals and len(records) < max_rows:
                                        seen_vals.add(k)
                                        records.append(
                                            {
                                                "entry_type": "local_path",
                                                "value": val,
                                                "file_name": p.name,
                                                "source_file": src,
                                            }
                                        )
                            bytes_read += len(chunk)
                            prev_tail = buf[-overlap:] if len(buf) > overlap else buf
                except Exception as ex:
                    self._log(f"parse_bits_jobs failed on {p}: {ex}", "WARNING")
        except Exception as ex:
            self._log(f"parse_bits_jobs failed: {ex}", "WARNING")
            return 0

        if not records:
            return 0
        return self.insert_records(
            table_name="parsed_bits_jobs",
            records=records,
            artifact_id="os_bits_jobs",
            category="OPERATING SYSTEM",
            display_name="BITS Transfer Jobs (qmgr)",
            source_tool="WindowsArtifactsParser",
        )

    def parse_rdp_cache(self) -> int:
        records: List[Dict[str, Any]] = []
        folder = self.staging_dir / "RDPCache"
        if not folder.is_dir():
            return 0
        try:
            for p in sorted(folder.rglob("*")):
                if not p.is_file() or p.suffix.lower() not in (".bin", ".bmc"):
                    continue
                try:
                    src = self._safe_source_file(p)
                    rel_parts = p.relative_to(folder).parts
                    user_name = rel_parts[0] if len(rel_parts) >= 2 else "Default"
                    st = p.stat()
                    sz = int(st.st_size)
                    mtime_iso = datetime.fromtimestamp(st.st_mtime, tz=timezone.utc).isoformat()
                    approx_tiles = 0
                    try:
                        with open(p, "rb") as fh:
                            hdr = fh.read(12)
                            if hdr.startswith(b"RDP8bmp"):
                                # Walk RDP8bmp tile headers up to 256 MB cap
                                fh.seek(12)
                                pos = 12
                                limit = min(sz, _MAX_ARTIFACT_READ_BYTES)
                                while pos + 12 <= limit:
                                    th = fh.read(12)
                                    if len(th) < 12:
                                        break
                                    _key, w, h = struct.unpack_from("<QHH", th, 0)
                                    if w == 0 or h == 0 or w > 4096 or h > 4096:
                                        break
                                    tile_bytes = int(w) * int(h) * 4
                                    approx_tiles += 1
                                    pos += 12 + tile_bytes
                                    if pos > limit:
                                        break
                                    fh.seek(pos)
                    except Exception:
                        approx_tiles = 0
                    if approx_tiles == 0 and sz > 0:
                        approx_tiles = max(1, sz // 4096)
                    records.append(
                        {
                            "user": user_name,
                            "file_name": p.name,
                            "size_bytes": sz,
                            "file_mtime_utc": mtime_iso,
                            "approx_tile_count": approx_tiles,
                            "source_file": src,
                        }
                    )
                except Exception as ex:
                    self._log(f"parse_rdp_cache failed on {p}: {ex}", "WARNING")
        except Exception as ex:
            self._log(f"parse_rdp_cache failed: {ex}", "WARNING")
            return 0

        if not records:
            return 0
        return self.insert_records(
            table_name="parsed_rdp_cache",
            records=records,
            artifact_id="os_rdp_cache",
            category="OPERATING SYSTEM",
            display_name="RDP Bitmap Cache Inventory",
            source_tool="WindowsArtifactsParser",
        )

    def parse(
        self,
        selected_artifacts: Optional[List[str]] = None,
        max_workers: Optional[int] = None,
    ) -> Dict[str, int]:
        self._log("Starting WindowsArtifactsParser...")
        results: Dict[str, int] = {}
        sub_parsers = (
            ("parsed_hosts_entries", self.parse_hosts),
            ("parsed_defender_mplog", self.parse_defender_mplog),
            ("parsed_pca_launches", self.parse_pca),
            ("parsed_sticky_notes", self.parse_sticky_notes),
            ("parsed_firewall_log", self.parse_firewall_log),
            ("parsed_wmi_persistence", self.parse_wmi_persistence),
            ("parsed_notepad_tabstate", self.parse_notepad_tabstate),
            ("parsed_bits_jobs", self.parse_bits_jobs),
            ("parsed_rdp_cache", self.parse_rdp_cache),
        )
        for tbl_name, fn in sub_parsers:
            try:
                results[tbl_name] = int(fn() or 0)
            except Exception as ex:
                self._log(f"WindowsArtifactsParser sub-parser {tbl_name} error: {ex}", "WARNING")
                results[tbl_name] = 0
        self._log(f"Finished WindowsArtifactsParser: {results}")
        return results
