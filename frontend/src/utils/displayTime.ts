import { useEffect, useState } from 'react';

/**
 * Display-timezone preference for artifact timestamps.
 *
 * The backend stores all artifact timestamps in UTC (matching forensic best practice:
 * raw evidence values are never rewritten). This module ONLY changes how those UTC
 * strings are rendered, so filtering/sorting/pivoting continue to operate on the
 * original UTC values and results are byte-identical regardless of display mode.
 *
 * Modes:
 *   'utc' (default) — render the stored UTC string exactly as received.
 *   'ist'           — render the same instant converted to IST (UTC+05:30) with an
 *                     " IST" suffix so the offset is always visible.
 */

export type DisplayTz = 'utc' | 'ist';

const STORAGE_KEY = 'wft_display_tz';
export const DISPLAY_TZ_EVENT = 'wft-display-tz-changed';
const IST_OFFSET_MS = 5.5 * 60 * 60 * 1000;

// Plain UTC ISO strings produced by the backend: "2024-02-01T10:00:00[.ffffff][Z]"
// or "2024-02-01 10:00:00". Anything else (already-localized text, FILETIME strings,
// tz-suffixed values) is left untouched — never guess, never fabricate.
const UTC_ISO_RE = /^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,6}))?(?:Z)?$/;

export function getDisplayTz(): DisplayTz {
  try {
    const v = window.localStorage.getItem(STORAGE_KEY);
    if (v === 'ist' || v === 'utc') return v;
  } catch {
    // storage unavailable (private mode / embedded webview) — fall back to UTC
  }
  return 'utc';
}

export function setDisplayTz(tz: DisplayTz): void {
  try {
    window.localStorage.setItem(STORAGE_KEY, tz);
  } catch {
    // ignore persistence failure; in-memory toggle still works for this session
  }
  try {
    window.dispatchEvent(new CustomEvent(DISPLAY_TZ_EVENT, { detail: tz }));
  } catch {
    // ignore
  }
}

export function displayTzLabel(tz?: DisplayTz): string {
  return (tz ?? getDisplayTz()) === 'ist' ? 'IST' : 'UTC';
}

const pad2 = (n: number): string => String(n).padStart(2, '0');

function toIstParts(y: number, mo: number, d: number, h: number, mi: number, s: number): [number, number, number, number, number, number] {
  const shifted = new Date(Date.UTC(y, mo - 1, d, h, mi, s) + IST_OFFSET_MS);
  return [
    shifted.getUTCFullYear(),
    shifted.getUTCMonth() + 1,
    shifted.getUTCDate(),
    shifted.getUTCHours(),
    shifted.getUTCMinutes(),
    shifted.getUTCSeconds(),
  ];
}

/**
 * Format an artifact timestamp for display. Non-ISO / non-UTC-parseable inputs are
 * returned unchanged so unknown formats are never silently mis-rendered.
 */
export function formatArtifactTimestamp(raw?: string | null): string {
  if (raw === null || raw === undefined) return '';
  const s = String(raw).trim();
  if (s === '') return '';
  const m = UTC_ISO_RE.exec(s);
  if (!m) return String(raw);
  if (getDisplayTz() !== 'ist') return s.replace('T', ' ');
  const [, ys, mos, ds, hs, mis, ss] = m;
  const [y, mo, d, h, mi, sec] = toIstParts(
    Number(ys),
    Number(mos),
    Number(ds),
    Number(hs),
    Number(mis),
    Number(ss),
  );
  return `${y}-${pad2(mo)}-${pad2(d)} ${pad2(h)}:${pad2(mi)}:${pad2(sec)} IST`;
}

/** Same as formatArtifactTimestamp but clipped to whole seconds ("YYYY-MM-DD HH:MM:SS"). */
export function formatArtifactTimestampSec(raw?: string | null): string {
  if (raw === null || raw === undefined || raw === '') return '';
  const formatted = formatArtifactTimestamp(raw);
  if (formatted.endsWith(' IST')) return formatted;
  return formatted.slice(0, 19);
}

/** Subscribe to display-timezone changes; re-renders consumers when the toggle flips. */
export function useDisplayTz(): DisplayTz {
  const [tz, setTzState] = useState<DisplayTz>(() => getDisplayTz());
  useEffect(() => {
    const handler = (evt: Event): void => {
      const detail = (evt as CustomEvent).detail;
      if (detail === 'ist' || detail === 'utc') setTzState(detail);
    };
    window.addEventListener(DISPLAY_TZ_EVENT, handler);
    return () => window.removeEventListener(DISPLAY_TZ_EVENT, handler);
  }, []);
  return tz;
}
