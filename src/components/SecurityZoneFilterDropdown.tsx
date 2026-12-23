import React, { useEffect, useRef, useState } from 'react';
import { Check, ChevronDown, Filter, Layers, Network, Shield } from 'lucide-react';

export type SecurityZoneFilterValue = 'ALL' | 'IT_CAMPUS' | 'DMZ' | 'OT_SUBNETS';

export interface SecurityZoneCounts {
  total?: number;
  IT_CAMPUS?: number;
  DMZ?: number;
  OT_SUBNETS?: number;
}

interface SecurityZoneFilterDropdownProps {
  value: SecurityZoneFilterValue;
  onChange: (next: SecurityZoneFilterValue) => void;
  counts?: SecurityZoneCounts;
  align?: 'left' | 'right';
  id?: string;
  labelPrefix?: string;
  fullWidth?: boolean;
}

interface ZoneOptionSpec {
  value: SecurityZoneFilterValue;
  label: string;
  shortLabel: string;
  cidr: string;
  tier: string;
  accentText: string;
  accentBg: string;
  accentBorder: string;
}

export const SECURITY_ZONE_OPTIONS: ZoneOptionSpec[] = [
  {
    value: 'ALL',
    label: 'All Security Zones',
    shortLabel: 'All Zones',
    cidr: 'IT Campus · DMZ · OT Subnets',
    tier: 'Unified Policy Scope',
    accentText: 'text-slate-100',
    accentBg: 'bg-slate-800/80',
    accentBorder: 'border-slate-600',
  },
  {
    value: 'IT_CAMPUS',
    label: 'IT Campus',
    shortLabel: 'IT Campus',
    cidr: '10.42.0.0/16',
    tier: 'Purdue L4 · Corporate & Wi-Fi LAN',
    accentText: 'text-sky-300',
    accentBg: 'bg-sky-950/75',
    accentBorder: 'border-sky-500/70',
  },
  {
    value: 'DMZ',
    label: 'DMZ',
    shortLabel: 'DMZ',
    cidr: '172.20.40.0/24',
    tier: 'Purdue L3.5 · Industrial Inspection Conduit',
    accentText: 'text-violet-300',
    accentBg: 'bg-violet-950/75',
    accentBorder: 'border-violet-500/70',
  },
  {
    value: 'OT_SUBNETS',
    label: 'OT Subnets',
    shortLabel: 'OT Subnets',
    cidr: '172.20.42.0/24 · 172.20.90.0/24',
    tier: 'Purdue L1/L2 · SCADA HMI & Fieldbus',
    accentText: 'text-amber-300',
    accentBg: 'bg-amber-950/75',
    accentBorder: 'border-amber-500/70',
  },
];

export const SecurityZoneFilterDropdown: React.FC<SecurityZoneFilterDropdownProps> = ({
  value,
  onChange,
  counts,
  align = 'right',
  id = 'fw-security-zone-dropdown',
  labelPrefix = 'Security Zone:',
  fullWidth = false,
}) => {
  const [isOpen, setIsOpen] = useState(false);
  const [highlightedIndex, setHighlightedIndex] = useState<number>(() =>
    Math.max(
      0,
      SECURITY_ZONE_OPTIONS.findIndex((opt) => opt.value === value)
    )
  );
  const containerRef = useRef<HTMLDivElement | null>(null);
  const triggerRef = useRef<HTMLButtonElement | null>(null);

  const selectedOption =
    SECURITY_ZONE_OPTIONS.find((opt) => opt.value === value) ?? SECURITY_ZONE_OPTIONS[0];

  useEffect(() => {
    const idx = SECURITY_ZONE_OPTIONS.findIndex((opt) => opt.value === value);
    if (idx >= 0) setHighlightedIndex(idx);
  }, [value, isOpen]);

  useEffect(() => {
    if (!isOpen) return;
    const handleOutsideClick = (event: MouseEvent) => {
      if (containerRef.current && !containerRef.current.contains(event.target as Node)) {
        setIsOpen(false);
      }
    };
    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        event.preventDefault();
        setIsOpen(false);
        triggerRef.current?.focus();
      } else if (event.key === 'ArrowDown') {
        event.preventDefault();
        setHighlightedIndex((prev) => (prev + 1) % SECURITY_ZONE_OPTIONS.length);
      } else if (event.key === 'ArrowUp') {
        event.preventDefault();
        setHighlightedIndex(
          (prev) => (prev - 1 + SECURITY_ZONE_OPTIONS.length) % SECURITY_ZONE_OPTIONS.length
        );
      } else if (event.key === 'Home') {
        event.preventDefault();
        setHighlightedIndex(0);
      } else if (event.key === 'End') {
        event.preventDefault();
        setHighlightedIndex(SECURITY_ZONE_OPTIONS.length - 1);
      } else if (event.key === 'Enter') {
        const focused = SECURITY_ZONE_OPTIONS[highlightedIndex];
        if (focused && containerRef.current?.contains(document.activeElement)) {
          event.preventDefault();
          onChange(focused.value);
          setIsOpen(false);
          triggerRef.current?.focus();
        }
      }
    };
    document.addEventListener('mousedown', handleOutsideClick);
    document.addEventListener('keydown', handleKeyDown);
    return () => {
      document.removeEventListener('mousedown', handleOutsideClick);
      document.removeEventListener('keydown', handleKeyDown);
    };
  }, [isOpen, highlightedIndex, onChange]);

  const getCountFor = (optVal: SecurityZoneFilterValue): number | undefined => {
    if (!counts) return undefined;
    if (optVal === 'ALL') {
      if (typeof counts.total === 'number') return counts.total;
      if (
        typeof counts.IT_CAMPUS === 'number' &&
        typeof counts.DMZ === 'number' &&
        typeof counts.OT_SUBNETS === 'number'
      ) {
        return counts.IT_CAMPUS + counts.DMZ + counts.OT_SUBNETS;
      }
      return undefined;
    }
    return counts[optVal];
  };

  const selectedCount = getCountFor(value);

  return (
    <div
      ref={containerRef}
      className={`relative text-left ${fullWidth ? 'block w-full' : 'inline-block'}`}
    >
      <button
        ref={triggerRef}
        id={id}
        type="button"
        aria-haspopup="listbox"
        aria-expanded={isOpen}
        aria-label={`Security zone filter: ${selectedOption.label}`}
        onClick={() => setIsOpen((prev) => !prev)}
        className={`fw-zone-dropdown-trigger inline-flex items-center justify-between gap-2 px-3 py-1.5 rounded-lg border text-xs font-mono font-semibold transition-colors whitespace-nowrap shrink-0 cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400 ${
          fullWidth ? 'w-full' : ''
        } ${
          value === 'ALL'
            ? 'bg-slate-950 hover:bg-slate-800 border-cyan-600/80 text-slate-100'
            : `fw-zone-dropdown-active ${selectedOption.accentBg} ${selectedOption.accentBorder} ${selectedOption.accentText}`
        }`}
      >
        <span className="inline-flex items-center gap-1.5 min-w-0">
          <Filter className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
          <span className="truncate">
            {labelPrefix} {selectedOption.shortLabel}
            {typeof selectedCount === 'number' ? ` (${selectedCount})` : ''}
          </span>
        </span>
        <ChevronDown
          className={`w-3.5 h-3.5 opacity-80 transition-transform duration-150 shrink-0 ${
            isOpen ? 'rotate-180' : ''
          }`}
        />
      </button>

      {isOpen && (
        <div
          role="listbox"
          aria-labelledby={id}
          className={`fw-zone-dropdown-menu absolute z-50 mt-1.5 w-72 rounded-xl bg-slate-950 border border-slate-700 shadow-2xl p-1.5 space-y-1 ${
            align === 'right' ? 'right-0' : 'left-0'
          }`}
        >
          <div className="px-2.5 py-1.5 border-b border-slate-800 flex items-center justify-between text-[10px] font-mono text-slate-400">
            <span className="font-semibold text-slate-300">Isolate Security Zone Policies</span>
            <span>Purdue L1–L4</span>
          </div>

          {SECURITY_ZONE_OPTIONS.map((opt, idx) => {
            const isSelected = opt.value === value;
            const isHighlighted = idx === highlightedIndex;
            const optCount = getCountFor(opt.value);
            return (
              <button
                key={opt.value}
                type="button"
                role="option"
                aria-selected={isSelected}
                onMouseEnter={() => setHighlightedIndex(idx)}
                onClick={() => {
                  onChange(opt.value);
                  setIsOpen(false);
                }}
                className={`fw-zone-dropdown-option w-full text-left px-2.5 py-2 rounded-lg border transition-colors flex items-start justify-between gap-2 cursor-pointer ${
                  isSelected
                    ? `fw-zone-dropdown-option-selected ${opt.accentBg} ${opt.accentBorder}`
                    : isHighlighted
                      ? 'bg-slate-900 border-slate-700'
                      : 'bg-transparent border-transparent hover:bg-slate-900 hover:border-slate-800'
                }`}
              >
                <div className="min-w-0 space-y-0.5">
                  <div className="flex items-center gap-1.5 text-xs font-mono font-bold">
                    {opt.value === 'ALL' ? (
                      <Layers className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
                    ) : opt.value === 'OT_SUBNETS' ? (
                      <Shield className="w-3.5 h-3.5 text-amber-400 shrink-0" />
                    ) : (
                      <Network
                        className={`w-3.5 h-3.5 shrink-0 ${
                          opt.value === 'IT_CAMPUS' ? 'text-sky-400' : 'text-violet-400'
                        }`}
                      />
                    )}
                    <span className={isSelected ? opt.accentText : 'text-slate-100'}>
                      {opt.label}
                    </span>
                  </div>
                  <div className="text-[10.5px] font-mono text-slate-400 truncate">
                    {opt.cidr}
                  </div>
                  <div className="text-[10px] text-slate-500 truncate">{opt.tier}</div>
                </div>

                <div className="flex items-center gap-1.5 shrink-0 pt-0.5 font-mono">
                  {typeof optCount === 'number' && (
                    <span className="text-[11px] font-bold text-slate-300 tabular-nums">
                      {optCount}
                    </span>
                  )}
                  {isSelected && <Check className="w-3.5 h-3.5 text-emerald-400" />}
                </div>
              </button>
            );
          })}
        </div>
      )}
    </div>
  );
};
