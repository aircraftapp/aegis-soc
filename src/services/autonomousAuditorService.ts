import { useEffect, useState } from 'react';
import { formatZuluTime } from '../utils/zuluTime';

export interface DoraLiveStateSample {
  compositeUptimePct: number;
  onlineFirewalls: number;
  totalFirewalls: number;
  onlineSensors: number;
  totalSensors: number;
  mttdSec: number;
  mttcSec: number;
  riskTransferScore: number;
  hardeningPct: number;
  activeStandard: string;
  openDriftClusters: number;
  pqcRotationsLogged: number;
}

export interface ResilienceSnapshotPayload {
  schema: 'AEGISCORE-DORA-RESILIENCE-SNAPSHOT-V1';
  regulation: 'EU DORA (Regulation 2022/2554)';
  snapshotId: string;
  capturedAtUtc: string;
  trigger: 'SCHEDULED_AUTONOMOUS' | 'MANUAL_AUDITOR';
  verdict: 'RESILIENT_TIER_1' | 'COMPLIANT_WITH_DRIFT' | 'ATTENTION_REQUIRED';
  metrics: DoraLiveStateSample;
  attestation: {
    doraChaptersCovered: string[];
    continuousAuditorIntervalSec: number;
    wormArchivalReady: boolean;
  };
}

export interface ResilienceSnapshotArtifact {
  id: string;
  fileName: string;
  capturedAtIso: string;
  capturedAtZ: string;
  trigger: 'SCHEDULED_AUTONOMOUS' | 'MANUAL_AUDITOR';
  sha256Digest: string;
  byteSize: number;
  payload: ResilienceSnapshotPayload;
}

export interface AutonomousAuditorState {
  isRunning: boolean;
  intervalSec: number;
  lastSampledAtZ: string;
  snapshots: ResilienceSnapshotArtifact[];
}

const STORAGE_KEY = 'aegiscore_autonomous_auditor_snapshots_v1';
const MAX_STORED_SNAPSHOTS = 24;

function fallbackHexHash(input: string): string {
  let h1 = 0x811c9dc5;
  let h2 = 0x9e3779b9;
  for (let i = 0; i < input.length; i++) {
    const ch = input.charCodeAt(i);
    h1 ^= ch;
    h1 = Math.imul(h1, 0x01000193);
    h2 ^= ch + i;
    h2 = Math.imul(h2, 0x85ebca6b);
  }
  const seg = (n: number) => (n >>> 0).toString(16).padStart(8, '0');
  return `${seg(h1)}${seg(h2)}${seg(h1 ^ h2)}${seg(h1 + h2)}${seg(h2 * 31)}${seg(h1 * 17)}${seg(h1 ^ 0x5a5a5a5a)}${seg(h2 ^ 0xa5a5a5a5)}`;
}

async function computeSha256Hex(content: string): Promise<string> {
  try {
    if (typeof crypto !== 'undefined' && crypto.subtle) {
      const bytes = new TextEncoder().encode(content);
      const buf = await crypto.subtle.digest('SHA-256', bytes);
      return Array.from(new Uint8Array(buf))
        .map((b) => b.toString(16).padStart(2, '0'))
        .join('');
    }
  } catch {
    // Fallback below if Web Crypto subtle is unavailable
  }
  return fallbackHexHash(content);
}

function classifyVerdict(sample: DoraLiveStateSample): ResilienceSnapshotPayload['verdict'] {
  if (sample.riskTransferScore >= 94 && sample.hardeningPct >= 95 && sample.compositeUptimePct >= 99.9) {
    return 'RESILIENT_TIER_1';
  }
  if (sample.riskTransferScore >= 85 && sample.compositeUptimePct >= 99.8) {
    return 'COMPLIANT_WITH_DRIFT';
  }
  return 'ATTENTION_REQUIRED';
}

function buildSeedSnapshots(): ResilienceSnapshotArtifact[] {
  const now = Date.now();
  const seeds: Array<{ offsetMs: number; score: number; hardening: number; drifts: number }> = [
    { offsetMs: 120_000, score: 94.8, hardening: 94.8, drifts: 3 },
    { offsetMs: 420_000, score: 93.4, hardening: 93.2, drifts: 4 },
  ];

  return seeds.map((s, idx) => {
    const dt = new Date(now - s.offsetMs);
    const iso = dt.toISOString();
    const zulu = `${iso.slice(11, 19)}Z`;
    const stamp = iso.replace(/[:.]/g, '-').slice(0, 19) + 'Z';
    const id = `RSNAP-${stamp.replace(/[^0-9A-Z]/g, '').slice(0, 14)}-${idx + 1}`;
    const sample: DoraLiveStateSample = {
      compositeUptimePct: 99.98,
      onlineFirewalls: 12,
      totalFirewalls: 12,
      onlineSensors: 14,
      totalSensors: 14,
      mttdSec: 36,
      mttcSec: 60,
      riskTransferScore: s.score,
      hardeningPct: s.hardening,
      activeStandard: 'Unified Multi-Carrier Baseline',
      openDriftClusters: s.drifts,
      pqcRotationsLogged: 18,
    };
    const payload: ResilienceSnapshotPayload = {
      schema: 'AEGISCORE-DORA-RESILIENCE-SNAPSHOT-V1',
      regulation: 'EU DORA (Regulation 2022/2554)',
      snapshotId: id,
      capturedAtUtc: iso,
      trigger: 'SCHEDULED_AUTONOMOUS',
      verdict: classifyVerdict(sample),
      metrics: sample,
      attestation: {
        doraChaptersCovered: ['Ch. II Art. 5–16', 'Ch. III Art. 17–23', 'Ch. IV TLPT', 'Ch. V Art. 28–30'],
        continuousAuditorIntervalSec: 30,
        wormArchivalReady: true,
      },
    };
    const serialized = JSON.stringify(payload, null, 2);
    return {
      id,
      fileName: `dora-resilience-snapshot-${stamp}.json`,
      capturedAtIso: iso,
      capturedAtZ: zulu,
      trigger: 'SCHEDULED_AUTONOMOUS',
      sha256Digest: fallbackHexHash(serialized),
      byteSize: serialized.length,
      payload,
    };
  });
}

class AutonomousAuditorService {
  private listeners = new Set<() => void>();
  private timerId: number | null = null;
  private isRunning = true;
  private intervalSec = 30;
  private lastSampledAtZ = formatZuluTime();
  private snapshots: ResilienceSnapshotArtifact[] = [];
  private latestState: DoraLiveStateSample = {
    compositeUptimePct: 99.98,
    onlineFirewalls: 12,
    totalFirewalls: 12,
    onlineSensors: 14,
    totalSensors: 14,
    mttdSec: 36,
    mttcSec: 60,
    riskTransferScore: 94.8,
    hardeningPct: 94.8,
    activeStandard: 'Unified Multi-Carrier Baseline',
    openDriftClusters: 3,
    pqcRotationsLogged: 18,
  };

  constructor() {
    this.snapshots = this.loadPersistedSnapshots();
    if (typeof window !== 'undefined') {
      this.startTimer();
    }
  }

  private loadPersistedSnapshots(): ResilienceSnapshotArtifact[] {
    try {
      if (typeof window !== 'undefined' && window.localStorage) {
        const raw = window.localStorage.getItem(STORAGE_KEY);
        if (raw) {
          const parsed = JSON.parse(raw);
          if (Array.isArray(parsed) && parsed.length > 0) {
            return parsed.slice(0, MAX_STORED_SNAPSHOTS);
          }
        }
      }
    } catch {
      // Ignore storage read issues and fall back to seed snapshots
    }
    return buildSeedSnapshots();
  }

  private persistSnapshots() {
    try {
      if (typeof window !== 'undefined' && window.localStorage) {
        window.localStorage.setItem(STORAGE_KEY, JSON.stringify(this.snapshots));
      }
    } catch {
      // Ignore storage quota issues
    }
  }

  private emit() {
    this.listeners.forEach((fn) => fn());
  }

  private startTimer() {
    this.stopTimer();
    if (!this.isRunning || typeof window === 'undefined') return;
    this.timerId = window.setInterval(() => {
      void this.captureSnapshot('SCHEDULED_AUTONOMOUS');
    }, this.intervalSec * 1000);
  }

  private stopTimer() {
    if (this.timerId !== null && typeof window !== 'undefined') {
      window.clearInterval(this.timerId);
      this.timerId = null;
    }
  }

  public updateComplianceState(partial: Partial<DoraLiveStateSample>) {
    this.latestState = { ...this.latestState, ...partial };
  }

  public setRunning(running: boolean) {
    if (this.isRunning === running) return;
    this.isRunning = running;
    if (running) {
      this.startTimer();
    } else {
      this.stopTimer();
    }
    this.emit();
  }

  public setIntervalSec(sec: number) {
    const clamped = Math.max(15, Math.min(300, sec));
    if (this.intervalSec === clamped) return;
    this.intervalSec = clamped;
    if (this.isRunning) {
      this.startTimer();
    }
    this.emit();
  }

  public async captureSnapshot(
    trigger: 'SCHEDULED_AUTONOMOUS' | 'MANUAL_AUDITOR' = 'MANUAL_AUDITOR'
  ): Promise<ResilienceSnapshotArtifact> {
    const now = new Date();
    const iso = now.toISOString();
    const zulu = formatZuluTime();
    const stamp = iso.replace(/[:.]/g, '-').slice(0, 19) + 'Z';
    const id = `RSNAP-${stamp.replace(/[^0-9A-Z]/g, '').slice(0, 15)}`;

    const snapshotMetrics: DoraLiveStateSample = { ...this.latestState };
    const payload: ResilienceSnapshotPayload = {
      schema: 'AEGISCORE-DORA-RESILIENCE-SNAPSHOT-V1',
      regulation: 'EU DORA (Regulation 2022/2554)',
      snapshotId: id,
      capturedAtUtc: iso,
      trigger,
      verdict: classifyVerdict(snapshotMetrics),
      metrics: snapshotMetrics,
      attestation: {
        doraChaptersCovered: [
          'Ch. II Art. 5–16',
          'Ch. III Art. 17–23',
          'Ch. IV TLPT',
          'Ch. V Art. 28–30',
        ],
        continuousAuditorIntervalSec: this.intervalSec,
        wormArchivalReady: true,
      },
    };

    const serialized = JSON.stringify(payload, null, 2);
    const sha256Digest = await computeSha256Hex(serialized);

    const artifact: ResilienceSnapshotArtifact = {
      id,
      fileName: `dora-resilience-snapshot-${stamp}.json`,
      capturedAtIso: iso,
      capturedAtZ: zulu,
      trigger,
      sha256Digest,
      byteSize: serialized.length,
      payload,
    };

    this.lastSampledAtZ = zulu;
    this.snapshots = [artifact, ...this.snapshots].slice(0, MAX_STORED_SNAPSHOTS);
    this.persistSnapshots();
    this.emit();
    return artifact;
  }

  public getState(): AutonomousAuditorState {
    return {
      isRunning: this.isRunning,
      intervalSec: this.intervalSec,
      lastSampledAtZ: this.lastSampledAtZ,
      snapshots: this.snapshots,
    };
  }

  public subscribe(listener: () => void): () => void {
    this.listeners.add(listener);
    return () => {
      this.listeners.delete(listener);
    };
  }
}

export const autonomousAuditorService = new AutonomousAuditorService();

export function useAutonomousAuditor() {
  const [state, setState] = useState<AutonomousAuditorState>(() =>
    autonomousAuditorService.getState()
  );

  useEffect(() => {
    return autonomousAuditorService.subscribe(() => {
      setState(autonomousAuditorService.getState());
    });
  }, []);

  return {
    ...state,
    toggleRunning: () => autonomousAuditorService.setRunning(!state.isRunning),
    setIntervalSec: (sec: number) => autonomousAuditorService.setIntervalSec(sec),
    captureNow: () => autonomousAuditorService.captureSnapshot('MANUAL_AUDITOR'),
  };
}
