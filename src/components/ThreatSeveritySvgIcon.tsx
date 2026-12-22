import React from 'react';
import { ThreatIntelIoc } from '../types/security';

interface ThreatSeveritySvgIconProps {
  severity: ThreatIntelIoc['severity'];
  updated?: boolean;
}

/**
 * Custom animated glowing SVG severity glyphs engineered for instant visual hierarchy:
 * - Critical: Octagonal alert shield with expanding crimson radar-pulse halo
 * - High: Sharp triangular warning beacon with amber luminous pulse
 * - Medium: Precision telemetry radar diamond with calm cyan shimmer
 */
export const ThreatSeveritySvgIcon: React.FC<ThreatSeveritySvgIconProps> = ({
  severity,
  updated = false,
}) => {
  if (severity === 'critical') {
    return (
      <svg
        viewBox="0 0 24 24"
        width="14"
        height="14"
        aria-hidden="true"
        className={`shrink-0 overflow-visible ${
          updated ? 'ioc-sev-svg-critical-updated' : 'ioc-sev-svg-critical'
        }`}
      >
        <circle
          cx="12"
          cy="12"
          r="9"
          fill="none"
          stroke={updated ? '#fda4af' : '#f43f5e'}
          strokeWidth="1.4"
          className="ioc-sev-svg-ring-ping"
        />
        <polygon
          points="12,2.8 19.6,7.2 19.6,16.8 12,21.2 4.4,16.8 4.4,7.2"
          fill="rgba(244, 63, 94, 0.24)"
          stroke={updated ? '#fecdd3' : '#fb7185'}
          strokeWidth="1.65"
          strokeLinejoin="round"
        />
        <line
          x1="12"
          y1="7.8"
          x2="12"
          y2="13.2"
          stroke="#fff1f2"
          strokeWidth="1.9"
          strokeLinecap="round"
        />
        <circle cx="12" cy="16.4" r="1.1" fill="#fff1f2" />
      </svg>
    );
  }

  if (severity === 'high') {
    return (
      <svg
        viewBox="0 0 24 24"
        width="14"
        height="14"
        aria-hidden="true"
        className="shrink-0 overflow-visible ioc-sev-svg-high"
      >
        <path
          d="M12 3.2L20.8 19.2H3.2L12 3.2Z"
          fill="rgba(245, 158, 11, 0.22)"
          stroke={updated ? '#fde68a' : '#fbbf24'}
          strokeWidth="1.65"
          strokeLinejoin="round"
        />
        <line
          x1="12"
          y1="9"
          x2="12"
          y2="14"
          stroke="#fef3c7"
          strokeWidth="1.8"
          strokeLinecap="round"
        />
        <circle cx="12" cy="16.8" r="1" fill="#fef3c7" />
      </svg>
    );
  }

  if (severity === 'low') {
    return (
      <svg
        viewBox="0 0 24 24"
        width="13"
        height="13"
        aria-hidden="true"
        className="shrink-0 overflow-visible"
      >
        <circle
          cx="12"
          cy="12"
          r="8.2"
          fill="rgba(16, 185, 129, 0.16)"
          stroke="#10b981"
          strokeWidth="1.55"
        />
        <circle cx="12" cy="12" r="2.6" fill="#6ee7b7" />
      </svg>
    );
  }

  return (
    <svg
      viewBox="0 0 24 24"
      width="13"
      height="13"
      aria-hidden="true"
      className="shrink-0 overflow-visible ioc-sev-svg-medium"
    >
      <polygon
        points="12,3.5 20.5,12 12,20.5 3.5,12"
        fill="rgba(56, 189, 248, 0.16)"
        stroke="#38bdf8"
        strokeWidth="1.55"
        strokeLinejoin="round"
      />
      <circle cx="12" cy="12" r="2.2" fill="#bae6fd" />
    </svg>
  );
};
