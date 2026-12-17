"""
Windows Forensic Toolkit (WFT) DFIR Suite - Multi-Layer Script & Payload Deobfuscator
====================================================================================
Unpacks and normalizes obfuscated scripts and payloads in memory prior to YARA-X
and heuristic scanning:
  - UTF-16LE / UTF-16BE decoding
  - PowerShell backtick/concat/`-f` format-string normalization & Batch caret normalization
  - Batch environment-variable substring expansion (%var:~offset,len%)
  - Base64 extraction + raw Deflate / Zlib / Gzip decompression
  - Hex / \\xHH / %uHHHH / %HH decoding
  - Char-code reconstruction ([char], String.fromCharCode, Chr/ChrW)
  - String reversal detection & unfolding
  - Microsoft Script Encoder (VBE / JSE `#@~^...^#~@`) decoding
  - PowerShell `-bxor` and single-byte XOR crib-assisted payload recovery
  - Structural obfuscation scoring (`obfuscation_score`)
"""
from __future__ import annotations

import base64
import gzip
import hashlib
import math
import re
import zlib
from typing import Dict, List, Optional, Sequence, Set, Tuple

# ---------------------------------------------------------------------------
# Constants & Compiled Regexes
# ---------------------------------------------------------------------------

_DEFAULT_MAX_BUFFER_BYTES = 2 * 1024 * 1024  # 2 MiB per single decoded layer

_B64_BLOB_RE = re.compile(r"(?<![A-Za-z0-9+/=])([A-Za-z0-9+/]{36,}={0,2})(?![A-Za-z0-9+/=])")
_B64_QUOTED_CONCAT_RE = re.compile(
    r"""(?:['"][A-Za-z0-9+/=]{8,}['"]\s*[+&]\s*){2,}['"][A-Za-z0-9+/=]{4,}['"]"""
)
_PS_BACKTICK_WORD_RE = re.compile(r"(?<=[A-Za-z0-9_$-])`(?=[A-Za-z0-9_$-])")
_PS_CONCAT_SINGLE_RE = re.compile(r"'([^'\r\n]{1,64})'\s*\+\s*'([^'\r\n]{1,64})'")
_PS_CONCAT_DOUBLE_RE = re.compile(r'"([^"\r\n]{1,64})"\s*\+\s*"([^"\r\n]{1,64})"')
_PS_FORMAT_OP_RE = re.compile(
    r"""\(\s*(['"])((?:[^{}'"]|\{\d+\})+)\1\s*-f\s*([^\r\n\)]{2,1024})\)""",
    re.IGNORECASE,
)
_PS_FORMAT_INLINE_RE = re.compile(
    r"""(['"])((?:[^{}'"\r\n]|\{\d+\}){4,256})\1\s*-f\s*((?:['"][^'"\r\n]{0,64}['"]\s*,?\s*){2,24})""",
    re.IGNORECASE,
)
_CMD_CARET_RE = re.compile(r"(?<=[A-Za-z0-9_.:/\\-])\^(?=[A-Za-z0-9_.:/\\-])")

_HEX_ESCAPE_SEQ_RE = re.compile(r"(?:\\x[0-9a-fA-F]{2}){8,}")
_JS_PCT_U_SEQ_RE = re.compile(r"(?:%u[0-9a-fA-F]{4}){6,}", re.IGNORECASE)
_URL_PCT_SEQ_RE = re.compile(r"(?:%[0-9a-fA-F]{2}){10,}")
_LONG_HEX_RE = re.compile(r"(?<![0-9a-fA-F])((?:[0-9a-fA-F]{2}){24,})(?![0-9a-fA-F])")
_HEX_BYTE_ARRAY_RE = re.compile(r"(?:0x[0-9a-fA-F]{1,2}\s*,\s*){12,}0x[0-9a-fA-F]{1,2}", re.IGNORECASE)

_JS_FROMCHARCODE_RE = re.compile(
    r"fromCharCode\s*\(\s*([0-9a-fA-FxX,\s]{12,16384})\)",
    re.IGNORECASE,
)
_PS_CHAR_ARRAY_RE = re.compile(
    r"\[char\[\]\]\s*@?\(\s*([0-9a-fA-FxX,\s]{12,16384})\)",
    re.IGNORECASE,
)
_PS_CHAR_CAST_SEQ_RE = re.compile(
    r"(?:\[char\]\s*(?:0x[0-9a-fA-F]{1,4}|\d{2,3})\s*(?:\+|,|\s)\s*){6,}\[char\]\s*(?:0x[0-9a-fA-F]{1,4}|\d{2,3})",
    re.IGNORECASE,
)
_VBS_CHR_SEQ_RE = re.compile(
    r"(?:ChrW?\s*\(\s*(?:&H[0-9a-fA-F]{1,4}|\d{2,3})\s*\)\s*(?:&|\+)\s*){6,}ChrW?\s*\(\s*(?:&H[0-9a-fA-F]{1,4}|\d{2,3})\s*\)",
    re.IGNORECASE,
)
_INT_ARRAY_JOIN_RE = re.compile(
    r"(?:\(\s*((?:\d{2,3}\s*,\s*){8,}\d{2,3})\s*\)\s*\|\s*(?:ForEach-Object|%|foreach)[^|\r\n]*\[char\])",
    re.IGNORECASE,
)

_BATCH_SET_RE = re.compile(r"(?im)^\s*@?set\s+\"?([A-Za-z0-9_]+)=([^\r\n\"]+)\"?\s*$")
_BATCH_SUBSTR_RE = re.compile(r"%([A-Za-z0-9_]+):~(-?\d+)(?:,(-?\d+))?%")
_BATCH_SIMPLE_VAR_RE = re.compile(r"%([A-Za-z0-9_]+)%")

_PS_BXOR_KEY_RE = re.compile(r"-bxor\s+(0x[0-9a-fA-F]{1,2}|\d{1,3})\b", re.IGNORECASE)
_PS_INT_LIST_RE = re.compile(r"\b((?:(?:0x[0-9a-fA-F]{1,2}|\d{1,3})\s*,\s*){10,}(?:0x[0-9a-fA-F]{1,2}|\d{1,3}))\b")

_REVERSED_MARKERS = (
    "llehsrewop",
    "noisserpxe-ekovni",
    "gnirtsdaolnwod",
    "ataddaolnwod",
    "tneilcbew",
    "llehs.tpircsw",
    "tcejboevitca",
    "dnammocdedocne",
    "gnirts46esabmorf",
    "tcejbo-wen",
    "tseuqerbew-ekovni",
    "erots-ekovni",
    "esnopser",
)

_FORWARD_SCRIPT_MARKERS = (
    "powershell",
    "invoke-expression",
    "downloadstring",
    "downloaddata",
    "webclient",
    "wscript.shell",
    "activexobject",
    "frombase64string",
    "encodedcommand",
    "new-object",
    "invoke-webrequest",
    "virtualalloc",
    "createremotethread",
    "amsiutils",
    "cmd.exe",
    "http://",
    "https://",
)

_XOR_CRIBS: Tuple[bytes, ...] = (
    b"This program cannot be run",
    b"powershell",
    b"PowerShell",
    b"Invoke-Expression",
    b"DownloadString",
    b"FromBase64String",
    b"WScript.Shell",
    b"ActiveXObject",
    b"VirtualAlloc",
    b"CreateRemoteThread",
    b"GetProcAddress",
    b"LoadLibraryA",
    b"kernel32.dll",
    b"ntdll.dll",
    b"cmd.exe /c",
    b"rundll32",
    b"mshta.exe",
    b"https://",
    b"http://",
)

# ---------------------------------------------------------------------------
# Microsoft Script Encoder (VBE / JSE) Decoder Tables
# ---------------------------------------------------------------------------

# Standard 64-byte pick sequence for Microsoft Script Encoder (screnc.exe)
_VBE_PICK_SEQ: Tuple[int, ...] = (
    1, 2, 0, 1, 2, 0, 2, 0, 0, 2, 0, 2, 1, 0, 2, 0,
    1, 0, 2, 0, 1, 1, 2, 0, 0, 2, 1, 0, 2, 0, 0, 2,
    1, 1, 0, 2, 0, 2, 0, 1, 0, 1, 1, 2, 0, 1, 0, 2,
    1, 0, 2, 0, 1, 1, 2, 0, 0, 1, 1, 2, 0, 1, 0, 2,
)

# Official 3x128 lookup tables mapping encoded byte -> plaintext byte (0x09..0x7E)
_VBE_RAW_TABLES: Tuple[Tuple[int, ...], ...] = (
    # Table 0
    (
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x57, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F,
        0x2E, 0x47, 0x7A, 0x56, 0x42, 0x6A, 0x2F, 0x26, 0x49, 0x41, 0x34, 0x32, 0x5B, 0x76, 0x72, 0x43,
        0x38, 0x39, 0x70, 0x45, 0x68, 0x71, 0x4F, 0x09, 0x62, 0x44, 0x23, 0x75, 0x3C, 0x7E, 0x3E, 0x5E,
        0xFF, 0x77, 0x4A, 0x61, 0x5D, 0x22, 0x4B, 0x6F, 0x4E, 0x3B, 0x4C, 0x50, 0x67, 0x2A, 0x7D, 0x74,
        0x54, 0x2B, 0x2D, 0x2C, 0x30, 0x6E, 0x6B, 0x66, 0x35, 0x25, 0x21, 0x64, 0x4D, 0x52, 0x63, 0x3F,
        0x7B, 0x78, 0x29, 0x28, 0x73, 0x59, 0x33, 0x7F, 0x6D, 0x55, 0x53, 0x7C, 0x3A, 0x5F, 0x65, 0x46,
        0x58, 0x31, 0x69, 0x6C, 0x5A, 0x48, 0x27, 0x5C, 0x3D, 0x24, 0x79, 0x37, 0x60, 0x51, 0x20, 0x36,
    ),
    # Table 1
    (
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x7B, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F,
        0x32, 0x30, 0x21, 0x29, 0x5B, 0x38, 0x33, 0x3D, 0x58, 0x3A, 0x35, 0x65, 0x39, 0x5C, 0x56, 0x73,
        0x66, 0x4E, 0x45, 0x6B, 0x62, 0x59, 0x78, 0x5E, 0x7D, 0x4A, 0x6D, 0x71, 0x3C, 0x60, 0x3E, 0x53,
        0xFF, 0x42, 0x27, 0x48, 0x72, 0x75, 0x31, 0x37, 0x4D, 0x52, 0x22, 0x54, 0x6A, 0x47, 0x64, 0x2D,
        0x20, 0x7F, 0x2E, 0x4C, 0x5D, 0x7E, 0x6C, 0x6F, 0x79, 0x74, 0x43, 0x26, 0x76, 0x25, 0x24, 0x2B,
        0x28, 0x23, 0x41, 0x34, 0x09, 0x2A, 0x44, 0x3F, 0x77, 0x3B, 0x55, 0x69, 0x61, 0x63, 0x50, 0x67,
        0x51, 0x49, 0x4F, 0x46, 0x68, 0x7C, 0x36, 0x70, 0x6E, 0x7A, 0x2F, 0x5F, 0x4B, 0x5A, 0x2C, 0x57,
    ),
    # Table 2
    (
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x6E, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F,
        0x2D, 0x75, 0x52, 0x60, 0x71, 0x5E, 0x49, 0x5C, 0x62, 0x7D, 0x29, 0x36, 0x20, 0x7C, 0x7A, 0x7F,
        0x6B, 0x63, 0x33, 0x2B, 0x68, 0x51, 0x66, 0x76, 0x31, 0x64, 0x54, 0x43, 0x3C, 0x3A, 0x3E, 0x7E,
        0xFF, 0x45, 0x2C, 0x2A, 0x74, 0x27, 0x37, 0x44, 0x79, 0x59, 0x2F, 0x6F, 0x26, 0x72, 0x6A, 0x39,
        0x7B, 0x3F, 0x38, 0x77, 0x67, 0x53, 0x47, 0x34, 0x78, 0x5D, 0x30, 0x23, 0x5A, 0x5B, 0x6C, 0x48,
        0x55, 0x70, 0x69, 0x2E, 0x4C, 0x21, 0x24, 0x4E, 0x50, 0x09, 0x56, 0x73, 0x35, 0x61, 0x4B, 0x58,
        0x3B, 0x57, 0x22, 0x6D, 0x4D, 0x25, 0x28, 0x46, 0x4A, 0x32, 0x41, 0x3D, 0x5F, 0x4F, 0x42, 0x65,
    ),
)

_VBE_ESCAPES: Dict[str, str] = {
    "#": "\r",
    "&": "\n",
    "!": "<",
    "*": ">",
    "$": "@",
}

_VBE_BLOCK_RE = re.compile(r"#@~\^[A-Za-z0-9+/]{6}==(.*?)[A-Za-z0-9+/]{6}==\^#~@", re.DOTALL)


def decode_vbe(text: str) -> Optional[str]:
    """Decode Microsoft Script Encoder (VBE / JSE `#@~^...^#~@`) payloads."""
    if "#@~^" not in text:
        return None
    matches = list(_VBE_BLOCK_RE.finditer(text))
    if not matches:
        return None

    decoded_parts: List[str] = []
    for m in matches:
        body = m.group(1)
        out: List[str] = []
        idx = 0
        pos = 0
        n = len(body)
        while pos < n:
            ch = body[pos]
            if ch == "@" and pos + 1 < n and body[pos + 1] in _VBE_ESCAPES:
                out.append(_VBE_ESCAPES[body[pos + 1]])
                pos += 2
                idx += 1
                continue
            code = ord(ch)
            if code < 128:
                tbl = _VBE_RAW_TABLES[_VBE_PICK_SEQ[idx % 64]]
                mapped = tbl[code]
                out.append(chr(mapped) if mapped != 0xFF else ch)
                idx += 1
            else:
                out.append(ch)
            pos += 1
        decoded_parts.append("".join(out))

    res = "\n".join(p for p in decoded_parts if p.strip())
    return res if res else None


def encode_vbe_for_test(plaintext: str) -> str:
    """
    Encode plaintext into Microsoft Script Encoder `#@~^...^#~@` format.
    Provided as a utility for deterministic unit testing of `decode_vbe`.
    """
    inv_tables: List[Dict[int, int]] = []
    for tbl in _VBE_RAW_TABLES:
        inv: Dict[int, int] = {}
        for enc_c, dec_c in enumerate(tbl):
            if dec_c != 0xFF and enc_c not in (0x3C, 0x3E, 0x40):
                inv[dec_c] = enc_c
        inv_tables.append(inv)
    rev_esc = {v: "@" + k for k, v in _VBE_ESCAPES.items()}

    out: List[str] = []
    idx = 0
    for ch in plaintext:
        if ch in rev_esc:
            out.append(rev_esc[ch])
            idx += 1
            continue
        code = ord(ch)
        if code < 128:
            t_idx = _VBE_PICK_SEQ[idx % 64]
            enc = inv_tables[t_idx].get(code, code)
            out.append(chr(enc))
            idx += 1
        else:
            out.append(ch)
    return "#@~^AAAAAA==" + "".join(out) + "AAAAAA==^#~@"


# ---------------------------------------------------------------------------
# Helper Decoders
# ---------------------------------------------------------------------------

def _safe_decompress(raw: bytes, max_out: int = _DEFAULT_MAX_BUFFER_BYTES) -> List[Tuple[str, bytes]]:
    """Attempt gzip, zlib, and raw deflate decompression with strict size limits."""
    results: List[Tuple[str, bytes]] = []
    if len(raw) < 6:
        return results

    # 1. GZIP magic
    if raw.startswith(b"\x1f\x8b"):
        try:
            dec = gzip.decompress(raw)
            if dec and len(dec) <= max_out:
                results.append(("gzip", dec))
                return results
        except Exception:
            pass

    # 2. ZLIB header (78 01 / 78 5E / 78 9C / 78 DA)
    if len(raw) >= 2 and raw[0] == 0x78 and raw[1] in (0x01, 0x5E, 0x9C, 0xDA):
        try:
            decomp = zlib.decompressobj()
            dec = decomp.decompress(raw, max_out + 1)
            if dec and len(dec) <= max_out:
                results.append(("zlib", dec))
                return results
        except Exception:
            pass

    # 3. Raw DEFLATE (PowerShell IO.Compression.DeflateStream)
    try:
        decomp = zlib.decompressobj(-zlib.MAX_WBITS)
        dec = decomp.decompress(raw, max_out + 1)
        if dec and len(dec) <= max_out and len(dec) >= 8:
            # Verify decoded output looks somewhat structured/textual or PE
            if dec[:2] == b"MZ" or _printable_ratio(dec[:512]) >= 0.65:
                results.append(("deflate", dec))
    except Exception:
        pass

    return results


def _printable_ratio(data: bytes) -> float:
    if not data:
        return 0.0
    printable = sum(1 for b in data if b in (9, 10, 13) or 32 <= b <= 126)
    return printable / len(data)


def _shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    n = len(data)
    ent = 0.0
    for c in counts:
        if c:
            p = c / n
            ent -= p * math.log2(p)
    return ent


def _decode_utf16_layer(data: bytes) -> Optional[Tuple[str, bytes]]:
    if len(data) < 8:
        return None
    if data.startswith(b"\xff\xfe"):
        try:
            txt = data[2:].decode("utf-16le", errors="ignore")
            if txt.strip():
                return ("utf16le", txt.encode("utf-8"))
        except Exception:
            return None
    if data.startswith(b"\xfe\xff"):
        try:
            txt = data[2:].decode("utf-16be", errors="ignore")
            if txt.strip():
                return ("utf16be", txt.encode("utf-8"))
        except Exception:
            return None
    # Heuristic null-interleaving check (without BOM)
    sample = data[:4096]
    if len(sample) >= 16:
        odd_zeros = sample[1::2].count(0)
        even_zeros = sample[0::2].count(0)
        half = len(sample) // 2
        if odd_zeros > half * 0.65 and even_zeros < half * 0.1:
            try:
                txt = data[: (len(data) // 2) * 2].decode("utf-16le", errors="ignore")
                if _printable_ratio(txt[:512].encode("utf-8", errors="ignore")) >= 0.70:
                    return ("utf16le", txt.encode("utf-8"))
            except Exception:
                pass
        elif even_zeros > half * 0.65 and odd_zeros < half * 0.1:
            try:
                txt = data[: (len(data) // 2) * 2].decode("utf-16be", errors="ignore")
                if _printable_ratio(txt[:512].encode("utf-8", errors="ignore")) >= 0.70:
                    return ("utf16be", txt.encode("utf-8"))
            except Exception:
                pass
    return None


def _normalize_script_text(text: str) -> Optional[str]:
    """Normalize carets, PowerShell backticks, string concatenations, and `-f` format strings."""
    changed = False
    cur = text

    # 1. PowerShell backtick removal inside identifiers/strings (e.g. I`n`v`o`k`e-E`x`p`r`e`s`s`i`o`n)
    if "`" in cur:
        new_cur = _PS_BACKTICK_WORD_RE.sub("", cur)
        if new_cur != cur:
            cur = new_cur
            changed = True

    # 2. Batch caret removal inside tokens (e.g. p^o^w^e^r^s^h^e^l^l)
    if "^" in cur:
        new_cur = _CMD_CARET_RE.sub("", cur)
        if new_cur != cur:
            cur = new_cur
            changed = True

    # 3. PowerShell `-f` format operator expansion: ("{1}{0}" -f 'EX','I') -> "IEX"
    if "-f" in cur.lower():
        def _expand_fmt(m: re.Match) -> str:
            fmt_str = m.group(2)
            args_raw = m.group(3)
            args = [a[1] for a in re.findall(r"""(['"])([^'"\r\n]*)\1""", args_raw)]
            if not args:
                return m.group(0)
            out = fmt_str
            for i, val in enumerate(args):
                out = out.replace(f"{{{i}}}", val)
            return f"'{out}'"

        new_cur = _PS_FORMAT_OP_RE.sub(_expand_fmt, cur)
        new_cur = _PS_FORMAT_INLINE_RE.sub(_expand_fmt, new_cur)
        if new_cur != cur:
            cur = new_cur
            changed = True

    # 4. Iteratively fold simple adjacent string concatenations ('a'+'b' / "a"+"b")
    for _ in range(8):
        prev = cur
        if "'+" in cur or "' +" in cur:
            cur = _PS_CONCAT_SINGLE_RE.sub(lambda m: f"'{m.group(1)}{m.group(2)}'", cur)
        if '"+' in cur or '" +' in cur:
            cur = _PS_CONCAT_DOUBLE_RE.sub(lambda m: f'"{m.group(1)}{m.group(2)}"', cur)
        if cur == prev:
            break
        changed = True

    return cur if changed and cur != text else None


def _expand_batch_substrings(text: str) -> Optional[str]:
    """Expand batch `set var=val` + `%var:~offset,len%` obfuscation."""
    if ":~" not in text:
        return None
    env_vars: Dict[str, str] = {}
    for m in _BATCH_SET_RE.finditer(text):
        env_vars[m.group(1).lower()] = m.group(2)
    if not env_vars:
        return None

    def _sub_slice(m: re.Match) -> str:
        name = m.group(1).lower()
        val = env_vars.get(name)
        if val is None:
            return m.group(0)
        start = int(m.group(2))
        length_str = m.group(3)
        if start < 0:
            start = max(0, len(val) + start)
        if length_str is None:
            return val[start:]
        length = int(length_str)
        if length < 0:
            return val[start : max(start, len(val) + length)]
        return val[start : start + length]

    expanded = _BATCH_SUBSTR_RE.sub(_sub_slice, text)
    # Also resolve simple %var% references defined in the script
    if expanded != text:
        expanded = _BATCH_SIMPLE_VAR_RE.sub(
            lambda m: env_vars.get(m.group(1).lower(), m.group(0)), expanded
        )
        # Clean carets left after expansion
        expanded = _CMD_CARET_RE.sub("", expanded)
        return expanded
    return None


def _decode_char_codes(text: str) -> Optional[str]:
    """Reconstruct strings built from char-code sequences (JS/PS/VBS)."""
    parts: List[str] = []

    def _parse_int_list(raw_nums: str) -> str:
        chars: List[str] = []
        for tok in re.findall(r"0x[0-9a-fA-F]+|\d+", raw_nums):
            try:
                v = int(tok, 16) if tok.lower().startswith("0x") else int(tok, 10)
                if 9 <= v <= 0xFFFF:
                    chars.append(chr(v))
            except Exception:
                continue
        return "".join(chars)

    for m in _JS_FROMCHARCODE_RE.finditer(text):
        s = _parse_int_list(m.group(1))
        if len(s) >= 6:
            parts.append(s)

    for m in _PS_CHAR_ARRAY_RE.finditer(text):
        s = _parse_int_list(m.group(1))
        if len(s) >= 6:
            parts.append(s)

    for m in _INT_ARRAY_JOIN_RE.finditer(text):
        s = _parse_int_list(m.group(1))
        if len(s) >= 6:
            parts.append(s)

    for m in _PS_CHAR_CAST_SEQ_RE.finditer(text):
        s = _parse_int_list(m.group(0))
        if len(s) >= 6:
            parts.append(s)

    for m in _VBS_CHR_SEQ_RE.finditer(text):
        nums = re.findall(r"&H[0-9a-fA-F]+|\d+", m.group(0), re.IGNORECASE)
        chars = []
        for tok in nums:
            try:
                v = int(tok[2:], 16) if tok.lower().startswith("&h") else int(tok, 10)
                if 9 <= v <= 0xFFFF:
                    chars.append(chr(v))
            except Exception:
                continue
        s = "".join(chars)
        if len(s) >= 6:
            parts.append(s)

    return "\n".join(parts) if parts else None


def _decode_hex_and_unescape(text: str) -> List[Tuple[str, bytes]]:
    """Decode \\xHH, %uHHHH, %HH, 0xHH byte arrays, and long hex blobs."""
    out: List[Tuple[str, bytes]] = []

    # 1. \xHH escape sequences
    x_chunks: List[bytes] = []
    for m in _HEX_ESCAPE_SEQ_RE.finditer(text):
        hex_str = m.group(0).replace("\\x", "").replace("\\X", "")
        try:
            x_chunks.append(bytes.fromhex(hex_str))
        except Exception:
            pass
    if x_chunks:
        out.append(("hex_esc", b"\n".join(x_chunks)))

    # 2. %uHHHH (JS unescape unicode)
    u_chunks: List[str] = []
    for m in _JS_PCT_U_SEQ_RE.finditer(text):
        chars = []
        for h in re.findall(r"%u([0-9a-fA-F]{4})", m.group(0), re.IGNORECASE):
            val = int(h, 16)
            # %uHHHH can represent either UTF-16LE pairs of ASCII bytes or direct unicode chars
            lo = val & 0xFF
            hi = (val >> 8) & 0xFF
            if 9 <= lo <= 126 and 9 <= hi <= 126:
                chars.append(chr(lo))
                chars.append(chr(hi))
            elif 9 <= val <= 0xFFFF:
                chars.append(chr(val))
        if chars:
            u_chunks.append("".join(chars))
    if u_chunks:
        out.append(("pct_u", "\n".join(u_chunks).encode("utf-8", errors="ignore")))

    # 3. %HH (URL / JS unescape)
    pct_chunks: List[bytes] = []
    for m in _URL_PCT_SEQ_RE.finditer(text):
        hex_str = m.group(0).replace("%", "")
        try:
            dec = bytes.fromhex(hex_str)
            if _printable_ratio(dec) >= 0.70:
                pct_chunks.append(dec)
        except Exception:
            pass
    if pct_chunks:
        out.append(("pct_hex", b"\n".join(pct_chunks)))

    # 4. 0xHH comma-separated byte arrays
    arr_chunks: List[bytes] = []
    for m in _HEX_BYTE_ARRAY_RE.finditer(text):
        try:
            bs = bytes(int(h, 16) for h in re.findall(r"0x([0-9a-fA-F]{1,2})", m.group(0), re.IGNORECASE))
            if len(bs) >= 12:
                arr_chunks.append(bs)
        except Exception:
            pass
    if arr_chunks:
        out.append(("hex_array", b"\n".join(arr_chunks)))

    # 5. Long raw hex strings (>= 48 hex chars = 24 bytes)
    raw_hex_chunks: List[bytes] = []
    for m in _LONG_HEX_RE.finditer(text):
        hs = m.group(1)
        if len(hs) > 2 * 1024 * 1024:
            continue
        # Skip standard 64-char SHA-256 hashes unless they decode to printable ASCII
        try:
            dec = bytes.fromhex(hs)
        except Exception:
            continue
        if dec[:2] == b"MZ" or _printable_ratio(dec[:256]) >= 0.80:
            raw_hex_chunks.append(dec)
    if raw_hex_chunks:
        out.append(("hex", b"\n".join(raw_hex_chunks)))

    return out


def _decode_base64_blobs(text: str, max_out: int = _DEFAULT_MAX_BUFFER_BYTES) -> List[Tuple[str, bytes]]:
    """Extract and decode Base64 blobs, including concatenated base64 and compressed payloads."""
    out: List[Tuple[str, bytes]] = []
    candidates: List[str] = []

    # Reassemble concatenated quoted base64 chunks first
    for m in _B64_QUOTED_CONCAT_RE.finditer(text):
        joined = "".join(re.findall(r"""['"]([A-Za-z0-9+/=]+)['"]""", m.group(0)))
        if len(joined) >= 36:
            candidates.append(joined)

    for m in _B64_BLOB_RE.finditer(text):
        tok = m.group(1)
        if len(tok) <= 4 * 1024 * 1024:
            candidates.append(tok)

    seen_toks: Set[str] = set()
    for tok in candidates[:40]:
        if tok in seen_toks:
            continue
        seen_toks.add(tok)
        # Skip all-hex strings that are just SHA256/MD5/GUIDs
        if re.fullmatch(r"[0-9a-fA-F]{32,128}", tok):
            continue
        padded = tok + ("=" * ((4 - len(tok) % 4) % 4))
        try:
            raw = base64.b64decode(padded, validate=True)
        except Exception:
            try:
                raw = base64.b64decode(padded, validate=False)
            except Exception:
                continue
        if not raw or len(raw) < 12 or len(raw) > max_out:
            continue

        # Check compression (gzip / zlib / raw deflate)
        decomp_layers = _safe_decompress(raw, max_out=max_out)
        if decomp_layers:
            for d_name, d_bytes in decomp_layers:
                out.append((f"base64+{d_name}", d_bytes))
                u16 = _decode_utf16_layer(d_bytes)
                if u16:
                    out.append((f"base64+{d_name}+{u16[0]}", u16[1]))
            continue

        # Check UTF-16LE/BE inside Base64 (e.g. PowerShell -EncodedCommand)
        u16 = _decode_utf16_layer(raw)
        if u16:
            out.append((f"base64+{u16[0]}", u16[1]))
            continue

        # Keep PE or readable text payloads
        if raw[:2] == b"MZ" or _printable_ratio(raw[:512]) >= 0.72:
            out.append(("base64", raw))

    return out


def _decode_reversed(text: str) -> Optional[str]:
    low = text.lower()
    if any(m in low for m in _REVERSED_MARKERS) or "[array]::reverse" in low or "-1..-" in low:
        rev = text[::-1]
        rev_low = rev.lower()
        if any(m in rev_low for m in _FORWARD_SCRIPT_MARKERS):
            return rev
    return None


def _decode_bxor_and_single_byte_xor(
    data: bytes, text: Optional[str], max_out: int = _DEFAULT_MAX_BUFFER_BYTES
) -> List[Tuple[str, bytes]]:
    """Decode explicit PowerShell `-bxor` arrays or single-byte XOR encoded payloads."""
    out: List[Tuple[str, bytes]] = []

    # 1. Explicit PowerShell `-bxor <key>` on integer/hex arrays
    if text and "-bxor" in text.lower():
        keys: Set[int] = set()
        for km in _PS_BXOR_KEY_RE.finditer(text):
            raw_k = km.group(1)
            try:
                kv = int(raw_k, 16) if raw_k.lower().startswith("0x") else int(raw_k, 10)
                if 1 <= kv <= 255:
                    keys.add(kv)
            except Exception:
                pass
        if keys:
            for lm in _PS_INT_LIST_RE.finditer(text):
                toks = re.findall(r"0x[0-9a-fA-F]{1,2}|\d{1,3}", lm.group(1))
                if len(toks) < 12 or len(toks) > 250000:
                    continue
                try:
                    arr = bytes(
                        (int(t, 16) if t.lower().startswith("0x") else int(t, 10)) & 0xFF
                        for t in toks
                    )
                except Exception:
                    continue
                for kv in sorted(keys):
                    dec = bytes(b ^ kv for b in arr)
                    if dec[:2] == b"MZ" or _printable_ratio(dec[:256]) >= 0.72:
                        out.append((f"bxor_0x{kv:02x}", dec))

    # 2. Fast crib-assisted single-byte XOR scan for opaque binary blobs (<= 1 MiB)
    # Skip already-plaintext ASCII and already-valid PE/ZIP/PDF/EVTX containers
    if (
        16 <= len(data) <= 1024 * 1024
        and data[:2] != b"MZ"
        and data[:4] not in (b"PK\x03\x04", b"%PDF", b"ElfF", b"regf", b"SQLi")
        and _printable_ratio(data[:512]) < 0.75
    ):
        # Fast search: check for XORed cribs directly in raw bytes using bytes.translate
        # Only decode full buffer if a crib matches for key k!
        sample = data[: min(len(data), 131072)]
        found_keys: List[int] = []
        for k in range(1, 256):
            # Quick check for XORed 'MZ' header at offset 0 (followed by DOS stub crib)
            if sample[0] == (0x4D ^ k) and sample[1] == (0x5A ^ k):
                stub_crib = bytes(b ^ k for b in b"This program")
                if stub_crib in sample[:512]:
                    found_keys.append(k)
                    if len(found_keys) >= 2:
                        break
                    continue
            # Check text cribs
            matched_crib = False
            for crib in _XOR_CRIBS:
                xcrib = bytes(b ^ k for b in crib)
                if xcrib in sample:
                    matched_crib = True
                    break
            if matched_crib:
                found_keys.append(k)
                if len(found_keys) >= 2:
                    break

        for k in found_keys:
            trans = bytes(i ^ k for i in range(256))
            dec = data[:max_out].translate(trans)
            out.append((f"xor_0x{k:02x}", dec))

    return out


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def decode_layers(
    data: bytes,
    max_depth: int = 3,
    max_total: int = 8 * 1024 * 1024,
) -> List[Tuple[str, bytes]]:
    """
    Iteratively unpack obfuscation layers from `data` up to `max_depth` levels,
    capped at `max_total` bytes across all emitted decoded buffers.

    Returns a list of `(layer_label, decoded_bytes)` pairs (excluding the original buffer).
    """
    if not data or max_depth <= 0 or max_total <= 0:
        return []

    orig_sha = hashlib.sha256(data).digest()
    seen_hashes: Set[bytes] = {orig_sha}
    emitted: List[Tuple[str, bytes]] = []
    total_bytes = 0

    # Queue entries: (depth, chain_label, buffer_bytes)
    frontier: List[Tuple[int, str, bytes]] = [(0, "", data)]

    def _add(next_depth: int, chain: str, label: str, buf: bytes) -> None:
        nonlocal total_bytes
        if not buf or len(buf) < 6:
            return
        if len(buf) > _DEFAULT_MAX_BUFFER_BYTES:
            buf = buf[:_DEFAULT_MAX_BUFFER_BYTES]
        if total_bytes + len(buf) > max_total:
            return
        digest = hashlib.sha256(buf).digest()
        if digest in seen_hashes:
            return
        seen_hashes.add(digest)
        full_label = f"{chain}>{label}" if chain else label
        emitted.append((full_label, buf))
        total_bytes += len(buf)
        if next_depth < max_depth:
            next_frontier.append((next_depth, full_label, buf))

    for _step in range(max_depth):
        if not frontier or total_bytes >= max_total:
            break
        next_frontier: List[Tuple[int, str, bytes]] = []
        for depth, chain, cur_buf in frontier:
            if total_bytes >= max_total:
                break
            next_depth = depth + 1

            # 1. GZIP/ZLIB direct container (for standalone compressed payloads at depth 0)
            if depth == 0 and cur_buf[:2] == b"\x1f\x8b":
                for d_lbl, d_buf in _safe_decompress(cur_buf):
                    _add(next_depth, chain, d_lbl, d_buf)

            # 2. UTF-16LE / UTF-16BE decoding
            u16 = _decode_utf16_layer(cur_buf)
            if u16 is not None:
                _add(next_depth, chain, u16[0], u16[1])

            # Only run text-oriented decoders on reasonably sized, non-PE buffers
            is_pe = len(cur_buf) >= 2 and cur_buf[:2] == b"MZ"
            text: Optional[str] = None
            if not is_pe and len(cur_buf) <= _DEFAULT_MAX_BUFFER_BYTES:
                if _printable_ratio(cur_buf[:2048]) >= 0.55:
                    try:
                        text = cur_buf.decode("utf-8", errors="ignore")
                    except Exception:
                        text = cur_buf.decode("latin-1", errors="ignore")

            if text:
                # 3. VBE / JSE Microsoft Script Encoder
                vbe_dec = decode_vbe(text)
                if vbe_dec:
                    _add(next_depth, chain, "vbe", vbe_dec.encode("utf-8", errors="ignore"))

                # 4. Batch substring expansion (%var:~offset,len%)
                bat_exp = _expand_batch_substrings(text)
                if bat_exp:
                    _add(next_depth, chain, "batch_substr", bat_exp.encode("utf-8", errors="ignore"))

                # 5. Carets, backticks, string concat, `-f` format strings
                norm_txt = _normalize_script_text(text)
                if norm_txt:
                    _add(next_depth, chain, "norm", norm_txt.encode("utf-8", errors="ignore"))

                # 6. Char codes ([char], fromCharCode, Chr)
                cc_txt = _decode_char_codes(text)
                if cc_txt:
                    _add(next_depth, chain, "charcode", cc_txt.encode("utf-8", errors="ignore"))

                # 7. Hex / \xHH / %uHHHH / %HH
                for h_lbl, h_buf in _decode_hex_and_unescape(text):
                    _add(next_depth, chain, h_lbl, h_buf)

                # 8. Base64 (+ deflate/zlib/gzip/utf16)
                for b_lbl, b_buf in _decode_base64_blobs(text):
                    _add(next_depth, chain, b_lbl, b_buf)

                # 9. String reversal
                rev_txt = _decode_reversed(text)
                if rev_txt:
                    _add(next_depth, chain, "reversed", rev_txt.encode("utf-8", errors="ignore"))

            # 10. PowerShell `-bxor` and single-byte XOR crib recovery
            if not is_pe:
                for x_lbl, x_buf in _decode_bxor_and_single_byte_xor(cur_buf, text):
                    _add(next_depth, chain, x_lbl, x_buf)

        frontier = next_frontier

    return emitted


def obfuscation_score(data: bytes) -> Tuple[int, List[str]]:
    """
    Compute a structural obfuscation score for script/text buffers.
    Designed so clean scripts/source files score < 4, while heavily obfuscated
    malicious scripts score >= 6.
    Returns `(score, list_of_reasons)`.
    """
    if not data or len(data) > 5 * 1024 * 1024:
        return (0, [])
    if len(data) >= 2 and data[:2] == b"MZ":
        return (0, [])

    # Decode UTF-16 if needed
    u16 = _decode_utf16_layer(data)
    raw_txt_bytes = u16[1] if u16 is not None else data
    if _printable_ratio(raw_txt_bytes[:2048]) < 0.60:
        return (0, [])

    text = raw_txt_bytes.decode("utf-8", errors="ignore")
    low = text.lower()
    score = 0
    reasons: List[str] = []

    # 1. VBE / JSE encoded script header
    if "#@~^" in text and "^#~@" in text:
        score += 6
        reasons.append("Microsoft Script Encoder (VBE/JSE) payload")

    # 2. PowerShell backtick obfuscation inside tokens
    bt_hits = len(_PS_BACKTICK_WORD_RE.findall(text))
    if bt_hits >= 8:
        score += 4
        reasons.append(f"Heavy PowerShell backtick obfuscation ({bt_hits} mid-token backticks)")
    elif bt_hits >= 4:
        score += 2
        reasons.append(f"PowerShell backtick obfuscation ({bt_hits} mid-token backticks)")

    # 3. Batch caret obfuscation inside tokens
    caret_hits = len(_CMD_CARET_RE.findall(text))
    if caret_hits >= 10:
        score += 4
        reasons.append(f"Heavy Batch caret obfuscation ({caret_hits} mid-token carets)")
    elif caret_hits >= 5:
        score += 2
        reasons.append(f"Batch caret obfuscation ({caret_hits} mid-token carets)")

    # 4. Batch environment variable substring expansion (%var:~N,M%)
    bat_sub_hits = len(_BATCH_SUBSTR_RE.findall(text))
    if bat_sub_hits >= 5:
        score += 6
        reasons.append(f"Batch substring slicing obfuscation ({bat_sub_hits} slices)")
    elif bat_sub_hits >= 3:
        score += 3
        reasons.append(f"Batch substring slicing ({bat_sub_hits} slices)")

    # 5. Dense char-code construction
    char_hits = 0
    if _JS_FROMCHARCODE_RE.search(text):
        for m in _JS_FROMCHARCODE_RE.finditer(text):
            if len(re.findall(r"\d+", m.group(1))) >= 12:
                char_hits += 1
    if _PS_CHAR_CAST_SEQ_RE.search(text) or _PS_CHAR_ARRAY_RE.search(text) or _INT_ARRAY_JOIN_RE.search(text):
        char_hits += 1
    if _VBS_CHR_SEQ_RE.search(text):
        char_hits += 1
    if char_hits > 0:
        score += 4
        reasons.append("Dense character-code string construction")

    # 6. PowerShell `-f` format-string obfuscation
    fmt_hits = len(_PS_FORMAT_OP_RE.findall(text)) + len(_PS_FORMAT_INLINE_RE.findall(text))
    if fmt_hits >= 3:
        score += 4
        reasons.append(f"PowerShell format-string obfuscation ({fmt_hits} -f expressions)")
    elif fmt_hits >= 1 and ("{0}" in text and "{1}" in text and "{2}" in text):
        score += 2
        reasons.append("PowerShell format-string reordering")

    # 7. Heavy string concatenation chains ('a'+'b'+'c'...)
    concat_hits = len(re.findall(r"""['"][^'"\r\n]{1,12}['"]\s*\+\s*['"][^'"\r\n]{1,12}['"]""", text))
    if concat_hits >= 12:
        score += 3
        reasons.append(f"Excessive short string concatenation ({concat_hits} fragments)")
    elif concat_hits >= 6:
        score += 2
        reasons.append(f"Short string concatenation ({concat_hits} fragments)")

    # 8. JS/VBS eval + unescape / %u / \x
    has_eval = bool(re.search(r"\b(?:eval|execute|executeglobal|iex|invoke-expression)\b", low))
    has_encoded_esc = bool(
        _JS_PCT_U_SEQ_RE.search(text)
        or _HEX_ESCAPE_SEQ_RE.search(text)
        or _URL_PCT_SEQ_RE.search(text)
    )
    if has_eval and has_encoded_esc:
        score += 5
        reasons.append("Dynamic eval/exec combined with encoded escape payload")
    elif has_eval and ("unescape(" in low or "fromcharcode" in low or "atob(" in low):
        score += 4
        reasons.append("Dynamic eval/exec combined with runtime string decoding")

    # 9. Long Base64 + decode/decompress/exec primitive
    long_b64 = [m.group(1) for m in _B64_BLOB_RE.finditer(text) if len(m.group(1)) >= 80]
    has_decode_exec = any(
        tok in low
        for tok in (
            "frombase64string",
            "deflatestream",
            "gzipstream",
            "memorystream",
            "-enc",
            "-encodedcommand",
            "invoke-expression",
            "iex ",
            "iex(",
            "atob(",
            "wscript.shell",
            "activexobject",
        )
    )
    if long_b64 and has_decode_exec:
        score += 4
        reasons.append(f"Embedded Base64 payload ({len(long_b64)} blob(s)) with decode/exec primitives")

    # 10. PowerShell -bxor decoding loop
    if "-bxor" in low and (_PS_INT_LIST_RE.search(text) or "foreach" in low or "%" in text):
        score += 4
        reasons.append("PowerShell XOR (-bxor) decoding routine")

    # 11. Reversed command keywords
    if any(m in low for m in _REVERSED_MARKERS):
        score += 5
        reasons.append("Reversed malicious command keywords")

    # 12. High text entropy bonus when already suspicious
    if score >= 3 and _shannon_entropy(raw_txt_bytes[:8192]) > 5.4:
        score += 1
        reasons.append("Elevated script text entropy")

    return (score, reasons)
