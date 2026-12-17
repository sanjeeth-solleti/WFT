"""
Windows Artifacts Parser (Hosts, Defender MPLog, PCA, Sticky Notes, Windows Firewall Log).
"""
from __future__ import annotations

import re
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from backend.parsers.base_parser import BaseParser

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
        )
        for tbl_name, fn in sub_parsers:
            try:
                results[tbl_name] = int(fn() or 0)
            except Exception as ex:
                self._log(f"WindowsArtifactsParser sub-parser {tbl_name} error: {ex}", "WARNING")
                results[tbl_name] = 0
        self._log(f"Finished WindowsArtifactsParser: {results}")
        return results
