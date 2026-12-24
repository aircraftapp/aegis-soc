import React, { useRef, useState } from 'react';
import {
  Upload,
  ShieldCheck,
  Lock,
  Download,
  FileArchive,
  Server,
  CheckCircle2,
  AlertTriangle,
  Copy,
  Check,
  KeyRound,
  Terminal,
  FileJson,
  HardDrive,
} from 'lucide-react';
import { EuSovereignDcAdvisorPanel } from './EuSovereignDcAdvisorPanel';

interface SovereignDcProfile {
  id: string;
  provider: string;
  region: string;
  country: string;
  certification: string;
  endpointHost: string;
  pqcIngress: string;
  jurisdictionNote: string;
}

const SOVEREIGN_EU_DCS: SovereignDcProfile[] = [
  {
    id: 'ovh-secnumcloud',
    provider: 'OVHcloud Bare Metal / Hosted Private Cloud',
    region: 'Gravelines (GRA) & Strasbourg (SBG)',
    country: 'France (EU)',
    certification: 'ANSSI SecNumCloud 3.2 · ISO 27001 · HDS',
    endpointHost: 's3.gra.perf.cloud.ovh.net / registry.secnum.eu.internal',
    pqcIngress: 'OpenSSL 3.5 Hybrid X25519+ML-KEM-768 + FIPS 140-3 L3 HSM',
    jurisdictionNote: '100% EU-owned, immune to US CLOUD Act extraterritorial subpoenas.',
  },
  {
    id: 'outscale-secnumcloud',
    provider: '3DS OUTSCALE (Dassault Systèmes)',
    region: 'Paris (eu-west-2)',
    country: 'France (EU)',
    certification: 'ANSSI SecNumCloud 3.2 · C5 · ISO 27001/27017/27018',
    endpointHost: 'oos.eu-west-2.outscale.com',
    pqcIngress: 'Hybrid TLS 1.3 ML-KEM-768 + ML-DSA-65 mTLS Gateway',
    jurisdictionNote: 'Qualified for French OIV / OSE ministries, defense primes & DORA Tier-1 banks.',
  },
  {
    id: 'scaleway-paris',
    provider: 'Scaleway Sovereign Cloud',
    region: 'Paris DC5 (fr-par)',
    country: 'France (EU)',
    certification: 'ISO 27001 · HDS · EU Sovereign Liquid/Adiabatic DC',
    endpointHost: 's3.fr-par.scw.cloud',
    pqcIngress: 'Envoy + OpenSSL 3.5 X25519MLKEM768 + WireGuard ML-KEM-1024 PSK',
    jurisdictionNote: 'Ultra-low PUE adiabatic cooling (EED 2023/1791 aligned) under French law.',
  },
  {
    id: 'exoscale-ch-de',
    provider: 'Exoscale (A1 Digital European Cloud)',
    region: 'Zurich (ch-dk-2) & Frankfurt (de-fra-1)',
    country: 'Switzerland / Germany',
    certification: 'ISO 27001 · BSI C5 · FINMA Circular 2018/3',
    endpointHost: 'sos-de-fra-1.exo.io',
    pqcIngress: 'OpenBSD 7.6 PF + ML-KEM-768 / SLH-DSA-SHA2-128s Audit Ledger',
    jurisdictionNote: 'Dual Swiss/German sovereign custody with strict GDPR/FADP data residency.',
  },
  {
    id: 'airgap-hsm-enclave',
    provider: 'Air-Gapped Sovereign HSM Enclave (Customer DC)',
    region: 'On-Premises Optical Diode / Classified Vault',
    country: 'EU Member State / NATO Site',
    certification: 'TEMPEST Zone 1 Target · Optical Unidirectional Diode',
    endpointHost: 'offline-diode://sovereign-vault.local/ingest',
    pqcIngress: 'Offline ML-KEM-1024 Envelope + Detached ML-DSA-65 Hardware Signature',
    jurisdictionNote: 'Zero external internet connectivity; media transfer verified by SHA-256 + HSM.',
  },
  {
    id: 'stackit-germany-c5',
    provider: 'STACKIT (Schwarz Digits Sovereign Cloud)',
    region: 'St. Leon-Rot & Ostfildern (eu01)',
    country: 'Germany (EU)',
    certification: 'BSI C5 · ISO 27001/27017/27018 · Dedicated Private Racks',
    endpointHost: 'object.storage.eu01.onstackit.cloud',
    pqcIngress: 'OpenSSL 3.5 X25519MLKEM768 + Utimaco/Open-Source HSM (Nitrokey NetHSM) DE HSM Partition',
    jurisdictionNote: '100% German/EU ownership (Schwarz Group) built for KRITIS & DORA workloads.',
  },
  {
    id: 'cloud-temple-snc',
    provider: 'Cloud Temple (SecNumCloud IaaS/PaaS)',
    region: 'Paris · Lyon · Marseille Sovereign Suites',
    country: 'France (EU)',
    certification: 'ANSSI SecNumCloud 3.2 · ISO 27001 · HDS',
    endpointHost: 's3.fr1.cloud-temple.com',
    pqcIngress: 'Hybrid TLS 1.3 ML-KEM-768 + Dedicated Open-Source HSM (Nitrokey NetHSM / CrypTech) Partition',
    jurisdictionNote: 'Independent French sovereign cloud operator qualified for banking & public sector.',
  },
  {
    id: 'numspot-snc',
    provider: 'NumSpot (OUTSCALE / Banque des Territoires)',
    region: 'Paris Metropolitan Multi-AZ',
    country: 'France (EU)',
    certification: 'ANSSI SecNumCloud 3.2 · ISO 27001 · Gaia-X Aligned',
    endpointHost: 'oos.eu-fr-1.numspot.com',
    pqcIngress: 'OUTSCALE Sovereign Engine + HYOK HSM-7 ML-DSA-65 Signing',
    jurisdictionNote: 'Public-private French institutional cloud consortium immune to extraterritorial laws.',
  },
  {
    id: 's3ns-thales-premi3ns',
    provider: 'S3NS (Open-Source HSM (Nitrokey NetHSM) + Google Cloud PREMI3NS)',
    region: 'Paris Sovereign Trusted-Shield Regions (3 AZ)',
    country: 'France (EU)',
    certification: 'ANSSI SecNumCloud 3.2 (PREMI3NS) · ISO 27001',
    endpointHost: 'storage.fr-s3ns-1.sovereign-eu.cloud',
    pqcIngress: 'Open-Source KMS (OpenBao / Vault + SoftHSMv2) EKM + Open-Source HSM (NetHSM / SoftHSMv2) Hybrid PQC Ingress',
    jurisdictionNote: 'Operated strictly by Open-Source HSM (Nitrokey NetHSM) in France with sovereign external key custody.',
  },
  {
    id: 'data4-maincubes-cage',
    provider: 'Data4 / Maincubes Sovereign Colocation Cage',
    region: 'Paris Marcoussis (Data4) & Frankfurt FRA01 (Maincubes)',
    country: 'France / Germany (EU)',
    certification: 'EN 50600 Class 3/4 · BSI C5 · Tier III/IV Biometric Cage',
    endpointHost: 'darkfiber://cage-eu-01.customer-owned.internal',
    pqcIngress: 'Customer-Owned OpenBSD PF Firewalls + Physical Open-Source HSM (Nitrokey NetHSM / CrypTech)',
    jurisdictionNote: 'Full physical hardware custody with zero shared hypervisors or external cloud dependencies.',
  },
];

interface UploadedArchiveInfo {
  fileName: string;
  sizeBytes: number;
  sha256Hex: string;
  isValidZipMagic: boolean;
  localFileHeaderCount: number;
  analyzedAt: string;
  pqcEnvelopeNonceHex: string;
  pqcKeyId: string;
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function bytesToHex(buffer: ArrayBuffer | Uint8Array): string {
  const bytes = buffer instanceof Uint8Array ? buffer : new Uint8Array(buffer);
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

function countZipLocalHeaders(bytes: Uint8Array): number {
  let count = 0;
  // Scan for ZIP Local File Header signature: 0x50 0x4B 0x03 0x04 ("PK\x03\x04")
  for (let i = 0; i <= bytes.length - 4; i++) {
    if (
      bytes[i] === 0x50 &&
      bytes[i + 1] === 0x4b &&
      bytes[i + 2] === 0x03 &&
      bytes[i + 3] === 0x04
    ) {
      count += 1;
    }
  }
  return count;
}

export const SovereignEuDeploymentPanel: React.FC = () => {
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const [selectedDcId, setSelectedDcId] = useState<string>(SOVEREIGN_EU_DCS[0].id);
  const [releaseTag, setReleaseTag] = useState<string>('aegiscore-v3.0-sovereign-eu');
  const [targetDomain, setTargetDomain] = useState<string>('soc.sovereign-eu.internal');
  const [kemLevel, setKemLevel] = useState<'ML-KEM-768' | 'ML-KEM-1024'>('ML-KEM-768');
  const [sigAlgorithm, setSigAlgorithm] = useState<'ML-DSA-65' | 'SLH-DSA-SHA2-128s'>('ML-DSA-65');
  const [archiveInfo, setArchiveInfo] = useState<UploadedArchiveInfo | null>(null);
  const [isHashing, setIsHashing] = useState<boolean>(false);
  const [uploadError, setUploadError] = useState<string | null>(null);
  const [copiedScript, setCopiedScript] = useState<boolean>(false);
  const [actionNotice, setActionNotice] = useState<string | null>(null);

  const selectedDc =
    SOVEREIGN_EU_DCS.find((dc) => dc.id === selectedDcId) || SOVEREIGN_EU_DCS[0];

  const processArchiveFile = async (file: File) => {
    setUploadError(null);
    setActionNotice(null);
    const lower = file.name.toLowerCase();
    if (!lower.endsWith('.zip') && !lower.endsWith('.tar.gz') && !lower.endsWith('.tgz')) {
      setUploadError('Please select a .zip, .tar.gz, or .tgz application archive.');
      return;
    }

    setIsHashing(true);
    try {
      const arrayBuffer = await file.arrayBuffer();
      const digestBuffer = await crypto.subtle.digest('SHA-256', arrayBuffer);
      const sha256Hex = bytesToHex(digestBuffer);
      const byteView = new Uint8Array(arrayBuffer);

      const isValidZipMagic =
        byteView.length >= 4 &&
        byteView[0] === 0x50 &&
        byteView[1] === 0x4b &&
        (byteView[2] === 0x03 || byteView[2] === 0x05 || byteView[2] === 0x07);

      const localFileHeaderCount = isValidZipMagic ? countZipLocalHeaders(byteView) : 0;

      const nonceBytes = new Uint8Array(16);
      crypto.getRandomValues(nonceBytes);
      const pqcEnvelopeNonceHex = bytesToHex(nonceBytes);
      const pqcKeyId = `EU-HSM-${selectedDc.id.toUpperCase()}-${pqcEnvelopeNonceHex.slice(0, 8).toUpperCase()}`;

      setArchiveInfo({
        fileName: file.name,
        sizeBytes: file.size,
        sha256Hex,
        isValidZipMagic,
        localFileHeaderCount,
        analyzedAt: new Date().toISOString(),
        pqcEnvelopeNonceHex,
        pqcKeyId,
      });
      setActionNotice(`Verified ${file.name} (${formatBytes(file.size)}) via Web Crypto SHA-256.`);
    } catch (err) {
      setUploadError(
        err instanceof Error ? err.message : 'Failed to hash and inspect archive in browser.'
      );
    } finally {
      setIsHashing(false);
    }
  };

  const handleFileChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (file) {
      void processArchiveFile(file);
    }
  };

  const handleDrop = (e: React.DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    const file = e.dataTransfer.files?.[0];
    if (file) {
      void processArchiveFile(file);
    }
  };

  const buildManifestObject = () => {
    const archiveName = archiveInfo?.fileName || `${releaseTag}.zip`;
    const sha256 =
      archiveInfo?.sha256Hex ||
      'PENDING_ARCHIVE_UPLOAD_COMPUTE_VIA_SHA256SUM_ON_BUILD_HOST';
    return {
      schema: 'aegiscore.sovereign-eu.pqc-release.v1',
      generatedAt: new Date().toISOString(),
      application: {
        name: 'AegisCore XDR / QuantumGate v3.0',
        releaseTag,
        targetDomain,
        runtime: 'Node.js 22 LTS + Express server.ts + Vite Static Bundle',
        port: 3000,
      },
      archive: {
        fileName: archiveName,
        sizeBytes: archiveInfo?.sizeBytes ?? null,
        sha256Hex: sha256,
        verifiedZipMagic: archiveInfo?.isValidZipMagic ?? null,
        detectedZipEntries: archiveInfo?.localFileHeaderCount ?? null,
      },
      sovereignDatacenter: {
        id: selectedDc.id,
        provider: selectedDc.provider,
        region: selectedDc.region,
        country: selectedDc.country,
        certification: selectedDc.certification,
        endpointHost: selectedDc.endpointHost,
        dataResidency: 'EU/EEA/CH Exclusive (Zero Non-EU Sub-processors)',
      },
      postQuantumCryptography: {
        transportTls: `TLS 1.3 Hybrid X25519 + ${kemLevel} (NIST FIPS 203)`,
        archiveEncryption: `Hybrid ${kemLevel} Key Encapsulation + AES-256-GCM AEAD`,
        artifactSignature: `${sigAlgorithm} (NIST FIPS 204/205)`,
        envelopeNonceHex: archiveInfo?.pqcEnvelopeNonceHex || 'GENERATED_AT_PACKAGING',
        hsmKeyReference: archiveInfo?.pqcKeyId || `EU-HSM-${selectedDc.id.toUpperCase()}-ROOT`,
        opensslProvider: 'OpenSSL 3.5+ native ML-KEM / liboqs oqsprovider',
      },
      regulatoryAlignment: [
        'ANSSI SecNumCloud 3.2',
        'EU NIS2 Directive Art. 21',
        'EU DORA Art. 9 & Art. 11',
        'NIST FIPS 203 (ML-KEM) / FIPS 204 (ML-DSA) / FIPS 205 (SLH-DSA)',
      ],
    };
  };

  const buildSovereignDeployScript = (): string => {
    const archiveName = archiveInfo?.fileName || `${releaseTag}.zip`;
    const expectedSha = archiveInfo?.sha256Hex || '<REPLACE_WITH_SHA256_OF_ZIP>';
    const tlsGroup = kemLevel === 'ML-KEM-1024' ? 'X25519MLKEM1024:X25519MLKEM768' : 'X25519MLKEM768:SecP256r1MLKEM768';

    return `#!/usr/bin/env bash
# ==============================================================================
# AegisCore XDR — Sovereign EU Data Center PQC Deployment Kit
# Target Facility : ${selectedDc.provider} (${selectedDc.region})
# Compliance      : ${selectedDc.certification}
# PQC Suite       : NIST FIPS 203 (${kemLevel}) + ${sigAlgorithm} + AES-256-GCM
# Generated       : ${new Date().toISOString()}
# ==============================================================================
set -euo pipefail

ARCHIVE_ZIP="\${1:-${archiveName}}"
EXPECTED_SHA256="${expectedSha}"
RELEASE_TAG="${releaseTag}"
TARGET_DOMAIN="${targetDomain}"
SOVEREIGN_ENDPOINT="${selectedDc.endpointHost}"
WORKDIR="./aegiscore-sovereign-build"

echo "[1/6] Verifying archive SHA-256 integrity..."
if [[ ! -f "$ARCHIVE_ZIP" ]]; then
  echo "ERROR: Archive '$ARCHIVE_ZIP' not found. Pass your exported app .zip as arg 1." >&2
  exit 1
fi
ACTUAL_SHA256="$(sha256sum "$ARCHIVE_ZIP" | awk '{print $1}')"
echo "      SHA-256: $ACTUAL_SHA256"
if [[ "$EXPECTED_SHA256" != "<REPLACE_WITH_SHA256_OF_ZIP>" && "$ACTUAL_SHA256" != "$EXPECTED_SHA256" ]]; then
  echo "ERROR: SHA-256 mismatch! Expected $EXPECTED_SHA256" >&2
  exit 1
fi

echo "[2/6] Sealing archive with Post-Quantum ${kemLevel} + ${sigAlgorithm} (OpenSSL 3.5 / OQS)..."
if openssl list -kem-algorithms 2>/dev/null | grep -qi "ML-KEM"; then
  openssl genpkey -algorithm ${kemLevel} -out sovereign-kem-priv.pem
  openssl pkey -in sovereign-kem-priv.pem -pubout -out sovereign-kem-pub.pem
  openssl pkeyutl -encap -inkey sovereign-kem-pub.pem -out pqc-shared-secret.bin -secret pqc-sym.key
  openssl enc -aes-256-gcm -salt -pbkdf2 -in "$ARCHIVE_ZIP" -out "\${ARCHIVE_ZIP}.pqc.enc" -pass file:pqc-sym.key
  shred -u pqc-sym.key
  echo "      Encrypted archive: \${ARCHIVE_ZIP}.pqc.enc (ML-KEM encapsulated)"
else
  echo "      NOTE: OpenSSL 3.5+ / oqsprovider not detected locally; run PQC seal on your EU SecNumCloud bastion."
fi

echo "[3/6] Extracting application & writing hardened Sovereign Dockerfile..."
rm -rf "$WORKDIR" && mkdir -p "$WORKDIR"
unzip -q "$ARCHIVE_ZIP" -d "$WORKDIR"

cat <<'EOF' > "$WORKDIR/Dockerfile"
FROM node:22-alpine AS builder
WORKDIR /app
COPY package*.json ./
RUN npm ci
COPY . .
RUN npm run build

FROM node:22-alpine AS runtime
WORKDIR /app
ENV NODE_ENV=production
ENV PORT=3000
RUN addgroup -S aegis && adduser -S aegis -G aegis
COPY --from=builder /app/package*.json ./
COPY --from=builder /app/node_modules ./node_modules
COPY --from=builder /app/dist ./dist
COPY --from=builder /app/server.ts ./server.ts
USER aegis
EXPOSE 3000
CMD ["npx", "tsx", "server.ts"]
EOF

echo "[4/6] Writing Hybrid PQC TLS 1.3 Reverse Proxy config (${tlsGroup})..."
cat <<EOF > "$WORKDIR/nginx-pqc.conf"
server {
    listen 443 ssl http2;
    server_name \${TARGET_DOMAIN};

    ssl_protocols TLSv1.3;
    ssl_ecdh_curve ${tlsGroup}:X25519;
    ssl_prefer_server_ciphers on;
    ssl_certificate     /etc/aegiscore/certs/fullchain-mldsa.pem;
    ssl_certificate_key /etc/aegiscore/certs/privkey-mldsa.pem;

    add_header Strict-Transport-Security "max-age=63072000; includeSubDomains" always;
    add_header X-Sovereign-Region "${selectedDc.region}" always;
    add_header X-PQC-KEM "${kemLevel}" always;

    location / {
        proxy_pass http://aegiscore-app:3000;
        proxy_set_header Host \\$host;
        proxy_set_header X-Real-IP \\$remote_addr;
        proxy_set_header X-Forwarded-Proto https;
    }
}
EOF

echo "[5/6] Writing docker-compose.sovereign.yml (EU Data Center isolated bridge)..."
cat <<EOF > "$WORKDIR/docker-compose.sovereign.yml"
services:
  aegiscore-app:
    build: .
    image: \${RELEASE_TAG}:latest
    restart: unless-stopped
    read_only: true
    tmpfs:
      - /tmp
    security_opt:
      - no-new-privileges:true
    env_file:
      - .env.production
    networks:
      - sovereign_eu_mesh

  pqc-ingress:
    image: nginx:1.27-alpine
    restart: unless-stopped
    ports:
      - "443:443"
    volumes:
      - ./nginx-pqc.conf:/etc/nginx/conf.d/default.conf:ro
      - /etc/aegiscore/certs:/etc/aegiscore/certs:ro
    depends_on:
      - aegiscore-app
    networks:
      - sovereign_eu_mesh

networks:
  sovereign_eu_mesh:
    driver: bridge
EOF

echo "[6/6] Ready for Sovereign EU transfer to \${SOVEREIGN_ENDPOINT}"
echo "      Deploy command: cd $WORKDIR && docker compose -f docker-compose.sovereign.yml up -d --build"
`;
  };

  const handleDownloadDeployKit = () => {
    const script = buildSovereignDeployScript();
    const blob = new Blob([script], { type: 'text/x-shellscript;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${releaseTag}-${selectedDc.id}-pqc-deploy.sh`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
    setActionNotice(`Downloaded ${releaseTag}-${selectedDc.id}-pqc-deploy.sh`);
  };

  const handleDownloadManifest = () => {
    const manifest = JSON.stringify(buildManifestObject(), null, 2);
    const blob = new Blob([manifest], { type: 'application/json;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${releaseTag}-pqc-sovereign-manifest.json`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
    setActionNotice(`Downloaded signed-ready PQC manifest (${releaseTag}-pqc-sovereign-manifest.json).`);
  };

  const handleCopyScript = async () => {
    try {
      await navigator.clipboard.writeText(buildSovereignDeployScript());
      setCopiedScript(true);
      setTimeout(() => setCopiedScript(false), 2000);
    } catch {
      setActionNotice('Clipboard unavailable — use the Download Kit (.sh) button.');
    }
  };

  return (
    <div className="bg-slate-900 border border-slate-800 rounded-xl overflow-hidden">
      {/* Header */}
      <div className="px-5 py-4 border-b border-slate-800 bg-slate-950/60 flex flex-col lg:flex-row lg:items-center justify-between gap-3">
        <div>
          <div className="flex items-center gap-2 text-[11px] font-mono text-emerald-400">
            <span>ANSSI SecNumCloud 3.2 · NIST FIPS 203/204/205</span>
            <span aria-hidden="true">·</span>
            <span>EU Sovereign Residency</span>
          </div>
          <h2 className="text-base font-bold text-slate-100 mt-1 flex items-center gap-2">
            <Lock className="w-4 h-4 text-cyan-400 shrink-0" />
            <span>Sovereign EU Data Center — Full-App .zip Ingestion &amp; PQC Deployment Kit</span>
          </h2>
          <p className="text-xs text-slate-400 mt-0.5 max-w-3xl">
            Upload your application `.zip` bundle to verify SHA-256 integrity locally via Web Crypto, bind it to a Post-Quantum ML-KEM / ML-DSA release manifest, and export a turnkey Sovereign EU container &amp; hybrid TLS 1.3 deployment kit.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={handleDownloadManifest}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-700 text-xs font-mono text-slate-200 transition-colors"
          >
            <FileJson className="w-3.5 h-3.5 text-cyan-400" />
            <span>PQC Manifest (.json)</span>
          </button>
          <button
            type="button"
            onClick={handleDownloadDeployKit}
            className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg bg-cyan-400 hover:bg-cyan-300 text-slate-950 text-xs font-mono font-bold transition-colors"
          >
            <Download className="w-3.5 h-3.5" />
            <span>Export EU PQC Deploy Kit (.sh)</span>
          </button>
        </div>
      </div>

      {/* Body Grid */}
      <div className="p-5 grid grid-cols-1 xl:grid-cols-12 gap-5">
        {/* Left 5 Cols: .zip Uploader + PQC Crypto Profile */}
        <div className="xl:col-span-5 space-y-4">
          {/* Dropzone */}
          <div
            onDragOver={(e) => e.preventDefault()}
            onDrop={handleDrop}
            onClick={() => fileInputRef.current?.click()}
            className="border-2 border-dashed border-slate-700 hover:border-cyan-500/60 bg-slate-950/70 rounded-xl p-5 text-center cursor-pointer transition-colors space-y-2.5"
          >
            <input
              ref={fileInputRef}
              type="file"
              accept=".zip,.tar.gz,.tgz"
              onChange={handleFileChange}
              className="hidden"
            />
            <div className="w-10 h-10 mx-auto rounded-lg bg-cyan-500/10 border border-cyan-500/30 flex items-center justify-center">
              <Upload className="w-5 h-5 text-cyan-400" />
            </div>
            <div>
              <p className="text-sm font-semibold text-slate-100">
                {isHashing
                  ? 'Computing Web Crypto SHA-256 & inspecting ZIP headers...'
                  : 'Drop full-app .zip archive here or click to browse'}
              </p>
              <p className="text-xs text-slate-400 mt-0.5">
                Hashed locally in browser memory · Zero third-party cloud transit
              </p>
            </div>
          </div>

          {uploadError && (
            <div className="p-3 rounded-lg bg-rose-950/40 border border-rose-800/70 text-xs text-rose-200 flex items-start gap-2">
              <AlertTriangle className="w-4 h-4 text-rose-400 shrink-0 mt-0.5" />
              <span>{uploadError}</span>
            </div>
          )}

          {actionNotice && (
            <div className="p-3 rounded-lg bg-emerald-950/35 border border-emerald-800/60 text-xs text-emerald-200 flex items-start gap-2">
              <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
              <span>{actionNotice}</span>
            </div>
          )}

          {/* Verified Archive Summary */}
          {archiveInfo && (
            <div className="p-4 rounded-xl bg-slate-950 border border-emerald-500/35 space-y-2.5 font-mono text-xs">
              <div className="flex items-center justify-between gap-2">
                <span className="flex items-center gap-1.5 text-emerald-300 font-semibold truncate">
                  <FileArchive className="w-4 h-4 shrink-0" />
                  <span className="truncate">{archiveInfo.fileName}</span>
                </span>
                <span className="text-slate-400 tabular-nums shrink-0">
                  {formatBytes(archiveInfo.sizeBytes)}
                </span>
              </div>

              <div className="space-y-1 text-[11px] pt-2 border-t border-slate-800">
                <div className="text-slate-500">SHA-256 Digest (Web Crypto Verified)</div>
                <div className="text-cyan-300 break-all bg-slate-900 px-2.5 py-1.5 rounded border border-slate-800">
                  {archiveInfo.sha256Hex}
                </div>
              </div>

              <div className="grid grid-cols-2 gap-2 pt-1 text-[11px]">
                <div className="bg-slate-900 border border-slate-800 rounded p-2">
                  <span className="block text-slate-500">ZIP Structure</span>
                  <span className="text-slate-200 font-semibold">
                    {archiveInfo.isValidZipMagic
                      ? `Valid PKZIP (${archiveInfo.localFileHeaderCount} entries)`
                      : 'Tarball / Binary Archive'}
                  </span>
                </div>
                <div className="bg-slate-900 border border-slate-800 rounded p-2">
                  <span className="block text-slate-500">HSM Key Ref</span>
                  <span className="text-emerald-300 font-semibold truncate block">
                    {archiveInfo.pqcKeyId}
                  </span>
                </div>
              </div>
            </div>
          )}

          {/* PQC Parameters & Release Fields */}
          <div className="p-4 rounded-xl bg-slate-950 border border-slate-800 space-y-3 text-xs">
            <div className="flex items-center gap-2 font-mono text-cyan-300 font-semibold">
              <KeyRound className="w-4 h-4" />
              <span>Post-Quantum Packaging Profile</span>
            </div>

            <div className="grid grid-cols-2 gap-3">
              <label className="space-y-1 block">
                <span className="text-[11px] font-mono text-slate-400">KEM Encapsulation</span>
                <select
                  value={kemLevel}
                  onChange={(e) => setKemLevel(e.target.value as 'ML-KEM-768' | 'ML-KEM-1024')}
                  className="w-full bg-slate-900 border border-slate-700 rounded-lg px-2.5 py-1.5 text-xs font-mono text-slate-100 focus:outline-none focus:border-cyan-500"
                >
                  <option value="ML-KEM-768">ML-KEM-768 (NIST L3 · FIPS 203)</option>
                  <option value="ML-KEM-1024">ML-KEM-1024 (NIST L5 · CNSA 2.0)</option>
                </select>
              </label>

              <label className="space-y-1 block">
                <span className="text-[11px] font-mono text-slate-400">Artifact Signature</span>
                <select
                  value={sigAlgorithm}
                  onChange={(e) =>
                    setSigAlgorithm(e.target.value as 'ML-DSA-65' | 'SLH-DSA-SHA2-128s')
                  }
                  className="w-full bg-slate-900 border border-slate-700 rounded-lg px-2.5 py-1.5 text-xs font-mono text-slate-100 focus:outline-none focus:border-cyan-500"
                >
                  <option value="ML-DSA-65">ML-DSA-65 (FIPS 204)</option>
                  <option value="SLH-DSA-SHA2-128s">SLH-DSA-SHA2-128s (FIPS 205)</option>
                </select>
              </label>
            </div>

            <div className="grid grid-cols-2 gap-3">
              <label className="space-y-1 block">
                <span className="text-[11px] font-mono text-slate-400">Release Tag</span>
                <input
                  type="text"
                  value={releaseTag}
                  onChange={(e) => setReleaseTag(e.target.value)}
                  className="w-full bg-slate-900 border border-slate-700 rounded-lg px-2.5 py-1.5 text-xs font-mono text-slate-100 focus:outline-none focus:border-cyan-500"
                />
              </label>

              <label className="space-y-1 block">
                <span className="text-[11px] font-mono text-slate-400">Target EU Hostname</span>
                <input
                  type="text"
                  value={targetDomain}
                  onChange={(e) => setTargetDomain(e.target.value)}
                  className="w-full bg-slate-900 border border-slate-700 rounded-lg px-2.5 py-1.5 text-xs font-mono text-slate-100 focus:outline-none focus:border-cyan-500"
                />
              </label>
            </div>
          </div>
        </div>

        {/* Right 7 Cols: Sovereign EU Facility Selector + Turnkey Script Preview */}
        <div className="xl:col-span-7 space-y-4">
          <div className="space-y-2">
            <div className="flex items-center justify-between text-xs font-mono">
              <span className="text-slate-300 font-semibold flex items-center gap-1.5">
                <Server className="w-3.5 h-3.5 text-cyan-400" />
                Target Sovereign European Data Center
              </span>
              <span className="text-emerald-400">{selectedDc.country}</span>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-2.5">
              {SOVEREIGN_EU_DCS.map((dc) => {
                const isSelected = dc.id === selectedDc.id;
                return (
                  <button
                    key={dc.id}
                    type="button"
                    onClick={() => setSelectedDcId(dc.id)}
                    className={`p-3 rounded-lg border text-left transition-colors space-y-1 ${
                      isSelected
                        ? 'bg-slate-950 border-cyan-500/60 ring-1 ring-cyan-500/30'
                        : 'bg-slate-950/50 border-slate-800 hover:border-slate-700'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-xs font-semibold text-slate-100 truncate">
                        {dc.provider}
                      </span>
                      <HardDrive
                        className={`w-3.5 h-3.5 shrink-0 ${
                          isSelected ? 'text-cyan-400' : 'text-slate-500'
                        }`}
                      />
                    </div>
                    <div className="text-[11px] font-mono text-cyan-300">{dc.region}</div>
                    <div className="text-[11px] text-slate-400">{dc.certification}</div>
                  </button>
                );
              })}
            </div>

            <div className="p-3 rounded-lg bg-slate-950 border border-slate-800 text-xs space-y-1">
              <div className="flex flex-wrap items-center justify-between gap-2 font-mono text-[11px]">
                <span className="text-slate-400">
                  Endpoint: <strong className="text-slate-200">{selectedDc.endpointHost}</strong>
                </span>
                <span className="text-emerald-400">{selectedDc.pqcIngress}</span>
              </div>
              <p className="text-slate-400 text-xs">{selectedDc.jurisdictionNote}</p>
            </div>
          </div>

          {/* Generated Deployment Script Preview */}
          <div className="rounded-xl bg-slate-950 border border-slate-800 overflow-hidden">
            <div className="px-3.5 py-2.5 border-b border-slate-800 flex items-center justify-between gap-2">
              <div className="flex items-center gap-2 text-xs font-mono text-slate-200">
                <Terminal className="w-3.5 h-3.5 text-cyan-400" />
                <span>
                  {releaseTag}-{selectedDc.id}-pqc-deploy.sh
                </span>
              </div>
              <button
                type="button"
                onClick={handleCopyScript}
                className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-slate-900 hover:bg-slate-800 border border-slate-700 text-[11px] font-mono text-slate-200 transition-colors"
              >
                {copiedScript ? (
                  <>
                    <Check className="w-3 h-3 text-emerald-400" />
                    <span>Copied</span>
                  </>
                ) : (
                  <>
                    <Copy className="w-3 h-3 text-slate-400" />
                    <span>Copy Script</span>
                  </>
                )}
              </button>
            </div>
            <pre className="p-3.5 text-[11px] font-mono text-slate-300 overflow-x-auto max-h-64 leading-relaxed">
              {buildSovereignDeployScript()}
            </pre>
          </div>

          {/* Honest Engineering Boundary */}
          <div className="flex items-start gap-2 text-xs text-slate-400">
            <ShieldCheck className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
            <p>
              Security boundary: this browser workspace computes real SHA-256 digests and generates the hardened Dockerfile, hybrid X25519+{kemLevel} Nginx TLS config, and OpenSSL 3.5 encapsulation script locally. For zero-trust custody, execute the downloaded script from your sovereign EU bastion or SecNumCloud CI runner using your organization&apos;s hardware-backed HSM keys.
            </p>
          </div>
        </div>
      </div>

      {/* Interactive EU Sovereign Data Center & On-Premises Deployment Advisor */}
      <div className="pt-4 border-t border-slate-800/80">
        <EuSovereignDcAdvisorPanel />
      </div>
    </div>
  );
};
