import { useEffect, useState } from 'react';

const NATO_MONTHS = [
  'JAN',
  'FEB',
  'MAR',
  'APR',
  'MAY',
  'JUN',
  'JUL',
  'AUG',
  'SEP',
  'OCT',
  'NOV',
  'DEC',
] as const;

function toDate(input?: Date | string | number): Date {
  if (input instanceof Date) return Number.isNaN(input.getTime()) ? new Date() : input;
  if (typeof input === 'number') return new Date(input);
  if (typeof input === 'string' && input.trim()) {
    const parsed = new Date(input);
    if (!Number.isNaN(parsed.getTime())) return parsed;
  }
  return new Date();
}

function pad2(n: number): string {
  return String(n).padStart(2, '0');
}

/**
 * Formats a timestamp as strict military 24-hour Zulu time: HH:MM:SSZ
 */
export function formatZuluTime(input?: Date | string | number): string {
  const dt = toDate(input);
  return `${pad2(dt.getUTCHours())}:${pad2(dt.getUTCMinutes())}:${pad2(dt.getUTCSeconds())}Z`;
}

/**
 * Formats a timestamp as an authoritative NATO ACP-121 Date-Time Group (DTG): DDHHMMZ MMM YY
 * Example: 051632Z DEC 26
 */
export function formatNatoDtg(input?: Date | string | number): string {
  const dt = toDate(input);
  const day = pad2(dt.getUTCDate());
  const hour = pad2(dt.getUTCHours());
  const min = pad2(dt.getUTCMinutes());
  const month = NATO_MONTHS[dt.getUTCMonth()];
  const year = pad2(dt.getUTCFullYear() % 100);
  return `${day}${hour}${min}Z ${month} ${year}`;
}

/**
 * Formats a timestamp as compact ISO-8601 Zulu without fractional milliseconds: YYYY-MM-DDTHH:MM:SSZ
 */
export function formatZuluIso(input?: Date | string | number): string {
  const dt = toDate(input);
  return `${dt.getUTCFullYear()}-${pad2(dt.getUTCMonth() + 1)}-${pad2(dt.getUTCDate())}T${formatZuluTime(dt)}`;
}

/**
 * Normalizes arbitrary telemetry timestamp strings (ISO, HH:MM:SS, HH:MM:SS UTC) into strict Zulu HH:MM:SSZ.
 */
export function normalizeToZuluStamp(raw: string): string {
  if (!raw) return formatZuluTime();
  const trimmed = raw.trim();
  if (/^\d{2}:\d{2}:\d{2}Z$/i.test(trimmed)) return trimmed.toUpperCase();
  if (/^\d{2}:\d{2}:\d{2}\s*UTC$/i.test(trimmed)) {
    return trimmed.replace(/\s*UTC$/i, 'Z');
  }
  if (/^\d{2}:\d{2}:\d{2}$/.test(trimmed)) {
    return `${trimmed}Z`;
  }
  if (trimmed.includes('T')) {
    const parsed = new Date(trimmed);
    if (!Number.isNaN(parsed.getTime())) {
      return formatZuluTime(parsed);
    }
    return `${trimmed.slice(11, 19)}Z`;
  }
  return trimmed;
}

export interface LiveZuluClockState {
  zuluTime: string;
  natoDtg: string;
  isoZulu: string;
}

/**
 * Synchronized 1Hz UTC/Zulu clock hook for military-grade SOC timing discipline.
 */
export function useZuluClock(): LiveZuluClockState {
  const [now, setNow] = useState<Date>(() => new Date());

  useEffect(() => {
    const timer = window.setInterval(() => {
      setNow(new Date());
    }, 1000);
    return () => window.clearInterval(timer);
  }, []);

  return {
    zuluTime: formatZuluTime(now),
    natoDtg: formatNatoDtg(now),
    isoZulu: formatZuluIso(now),
  };
}
