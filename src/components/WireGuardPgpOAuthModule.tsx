import React, { useCallback, useEffect, useState } from 'react';
import * as openpgp from 'openpgp';
import {
  Key,
  Lock,
  ShieldCheck,
  ShieldAlert,
  Download,
  Copy,
  Check,
  RefreshCw,
  LogIn,
  Terminal,
  Trash2,
  CheckCircle2,
  AlertTriangle,
  ExternalLink,
  Fingerprint,
} from 'lucide-react';
import { useFirebase } from '../context/FirebaseContext';

interface PgpAuthorityInfo {
  userId: string;
  fingerprint: string;
  keyId: string;
  algorithm: string;
  publicKeyArmored: string;
}

interface WireGuardGatewayInfo {
  endpoint: string;
  gatewayPublicKey: string;
  subnetCidr: string;
  pqcPskPolicy: string;
}

interface WireGuardPeerRecord {
  peerId: string;
  ownerUid: string;
  oauthEmail: string;
  oauthProvider: string;
  enclave: string;
  targetOs: 'OpenBSD' | 'FreeBSD' | 'Linux';
  assignedTunnelIp: string;
  peerPublicKey: string;
  pqcPskEnabled: boolean;
  pgpSigned: boolean;
  pgpEncryptedToClient: boolean;
  issuedAtUtc: string;
  expiresAtUtc: string;
  status: 'ACTIVE' | 'REVOKED';
}

interface ProvisionedBundle {
  peer: WireGuardPeerRecord;
  wgConfigPlaintext: string;
  osDeploymentSnippet: string;
  pgpSignedConfig: string;
  pgpEncryptedConfig: string | null;
  pgpAuthorityFingerprint: string;
}

export const WireGuardPgpOAuthModule: React.FC = () => {
  const { user, signInWithGoogle, isSigningIn } = useFirebase();

  const [authority, setAuthority] = useState<PgpAuthorityInfo | null>(null);
  const [gateway, setGateway] = useState<WireGuardGatewayInfo | null>(null);
  const [oidcConfigured, setOidcConfigured] = useState(false);
  const [oidcCallbackUrl, setOidcCallbackUrl] = useState('');
  const [oidcConnectedEmail, setOidcConnectedEmail] = useState<string | null>(null);
  const [peers, setPeers] = useState<WireGuardPeerRecord[]>([]);
  const [isLoading, setIsLoading] = useState(true);

  // Provisioning form state
  const [enclave, setEnclave] = useState('Scaleway EU PostgreSQL VPC');
  const [targetOs, setTargetOs] = useState<'OpenBSD' | 'FreeBSD' | 'Linux'>('OpenBSD');
  const [ttlMinutes, setTtlMinutes] = useState<number>(240);
  const [clientPgpPublicKey, setClientPgpPublicKey] = useState('');
  const [clientPgpPrivateKeyGenerated, setClientPgpPrivateKeyGenerated] = useState<string | null>(null);
  const [isGeneratingClientGpg, setIsGeneratingClientGpg] = useState(false);
  const [isProvisioning, setIsProvisioning] = useState(false);
  const [provisioned, setProvisioned] = useState<ProvisionedBundle | null>(null);
  const [activeOutputTab, setActiveOutputTab] = useState<'pgp_signed' | 'wg_plain' | 'os_cli' | 'pgp_encrypted'>('pgp_signed');

  // Signature verification workbench
  const [verifyInput, setVerifyInput] = useState('');
  const [verifyResult, setVerifyResult] = useState<{
    valid: boolean;
    message: string;
  } | null>(null);
  const [isVerifyingPgp, setIsVerifyingPgp] = useState(false);

  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [feedback, setFeedback] = useState<{ type: 'ok' | 'err'; text: string } | null>(null);

  const fetchStatus = useCallback(async () => {
    setIsLoading(true);
    try {
      const headers: Record<string, string> = {};
      if (user) {
        const idToken = await user.getIdToken();
        headers.Authorization = `Bearer ${idToken}`;
      }
      const res = await fetch('/api/ztna/wireguard-pgp/status', { headers });
      if (res.ok) {
        const data = await res.json();
        setAuthority(data.pgpAuthority || null);
        setGateway(data.wireguardGateway || null);
        setOidcConfigured(Boolean(data.oidcConfigured));
        setOidcCallbackUrl(String(data.oidcCallbackUrl || ''));
        setPeers(Array.isArray(data.peers) ? data.peers : []);
      }
    } catch {
      // Ignore transient network errors
    } finally {
      setIsLoading(false);
    }
  }, [user]);

  useEffect(() => {
    void fetchStatus();
  }, [fetchStatus]);

  // Listen for OIDC OAuth popup completion via postMessage (strict same-origin verification)
  useEffect(() => {
    const handleMessage = (event: MessageEvent) => {
      if (event.origin !== window.location.origin) {
        return;
      }
      if (event.data?.type === 'OAUTH_AUTH_SUCCESS') {
        setOidcConnectedEmail(String(event.data.email || 'oidc-operator@sovereign.eu'));
        setFeedback({
          type: 'ok',
          text: `Sovereign OIDC OAuth session verified for ${String(event.data.email || 'operator')}.`,
        });
      }
    };
    window.addEventListener('message', handleMessage);
    return () => window.removeEventListener('message', handleMessage);
  }, []);

  const handleConnectExternalOidc = async () => {
    setFeedback(null);
    try {
      const res = await fetch('/api/oauth/oidc/url');
      const data = await res.json();
      if (!data.configured || !data.url) {
        setFeedback({
          type: 'err',
          text:
            data.message ||
            'External OIDC IdP is not configured yet. Sign in with Google OAuth above or set OIDC env vars.',
        });
        return;
      }
      const popup = window.open(data.url, 'aegiscore_oidc_oauth', 'width=600,height=700');
      if (!popup) {
        setFeedback({
          type: 'err',
          text: 'Browser blocked the OAuth popup window. Allow popups for this site and try again.',
        });
      }
    } catch {
      setFeedback({ type: 'err', text: 'Failed to contact OIDC OAuth endpoint.' });
    }
  };

  // Generate an ephemeral client-side GnuPG ECC keypair inside the browser so users can test end-to-end PGP encryption immediately
  const handleGenerateClientGpgKey = async () => {
    setIsGeneratingClientGpg(true);
    setFeedback(null);
    try {
      const email = user?.email || oidcConnectedEmail || 'operator@aegiscore.eu';
      const { privateKey, publicKey } = await openpgp.generateKey({
        type: 'ecc',
        curve: 'ed25519Legacy',
        userIDs: [{ name: user?.displayName || 'AegisCore Operator', email }],
        format: 'armored',
      });
      setClientPgpPublicKey(publicKey);
      setClientPgpPrivateKeyGenerated(privateKey);
      setFeedback({
        type: 'ok',
        text: 'Generated local GnuPG ECC (Ed25519/Curve25519) keypair in browser memory. Your private key never leaves the browser.',
      });
    } catch {
      setFeedback({ type: 'err', text: 'Unable to generate browser OpenPGP keypair.' });
    } finally {
      setIsGeneratingClientGpg(false);
    }
  };

  const handleProvisionTunnel = async () => {
    setFeedback(null);
    if (!user) {
      setFeedback({
        type: 'err',
        text: 'Sign in with Google OAuth first so the server can cryptographically bind the WireGuard peer to your verified OAuth identity.',
      });
      return;
    }

    setIsProvisioning(true);
    try {
      const idToken = await user.getIdToken();
      const res = await fetch('/api/ztna/wireguard/provision', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${idToken}`,
        },
        body: JSON.stringify({
          enclave,
          targetOs,
          ttlMinutes,
          clientPgpPublicKey: clientPgpPublicKey.trim() || undefined,
        }),
      });
      const json = await res.json();
      if (!res.ok) {
        throw new Error(json?.error || 'Failed to provision WireGuard tunnel.');
      }
      setProvisioned(json);
      setVerifyInput(json.pgpSignedConfig);
      setVerifyResult(null);
      setActiveOutputTab(json.pgpEncryptedConfig ? 'pgp_encrypted' : 'pgp_signed');
      await fetchStatus();
      setFeedback({
        type: 'ok',
        text: `Provisioned OAuth-bound WireGuard peer ${json.peer.peerId} (${json.peer.assignedTunnelIp}) with 256-bit PQC PresharedKey and GnuPG RFC 4880 signature.`,
      });
    } catch (err) {
      setFeedback({
        type: 'err',
        text: err instanceof Error ? err.message : 'Provisioning failed.',
      });
    } finally {
      setIsProvisioning(false);
    }
  };

  const handleRevokePeer = async (peerId: string) => {
    if (!user) return;
    setFeedback(null);
    try {
      const idToken = await user.getIdToken();
      const res = await fetch('/api/ztna/wireguard/revoke', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${idToken}`,
        },
        body: JSON.stringify({ peerId }),
      });
      const json = await res.json();
      if (!res.ok) throw new Error(json?.error || 'Revocation failed.');
      await fetchStatus();
      setFeedback({
        type: 'ok',
        text: `WireGuard peer ${peerId} revoked immediately across gateway allowlist.`,
      });
    } catch (err) {
      setFeedback({
        type: 'err',
        text: err instanceof Error ? err.message : 'Could not revoke peer.',
      });
    }
  };

  const handleVerifyPgpSignature = async () => {
    if (!verifyInput.trim()) return;
    setIsVerifyingPgp(true);
    setVerifyResult(null);
    try {
      const res = await fetch('/api/ztna/wireguard/verify-pgp', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ armoredSignedText: verifyInput }),
      });
      const json = await res.json();
      if (json.valid) {
        setVerifyResult({
          valid: true,
          message: `VALID GnuPG SIGNATURE — Signed by Key ID ${json.signerKeyId} (${json.authorityFingerprint.slice(0, 16)}...) at ${json.verifiedAtUtc.slice(11, 19)} UTC.`,
        });
      } else {
        setVerifyResult({
          valid: false,
          message: json.reason || 'Signature verification failed.',
        });
      }
    } catch {
      setVerifyResult({ valid: false, message: 'Verification request failed.' });
    } finally {
      setIsVerifyingPgp(false);
    }
  };

  const copyText = (id: string, text: string) => {
    void navigator.clipboard.writeText(text);
    setCopiedId(id);
    setTimeout(() => setCopiedId(null), 1800);
  };

  const downloadFile = (filename: string, content: string) => {
    const blob = new Blob([content], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    a.click();
    URL.revokeObjectURL(url);
  };

  const activeTextToDisplay = provisioned
    ? activeOutputTab === 'pgp_signed'
      ? provisioned.pgpSignedConfig
      : activeOutputTab === 'wg_plain'
        ? provisioned.wgConfigPlaintext
        : activeOutputTab === 'os_cli'
          ? provisioned.osDeploymentSnippet
          : provisioned.pgpEncryptedConfig || 'Provide a client GnuPG Public Key before provisioning to generate an encrypted .asc bundle.'
    : '';

  return (
    <div className="space-y-5">
      {/* Header & OAuth Identity Status */}
      <section className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4 pb-4 border-b border-slate-800">
          <div>
            <div className="text-[11px] font-mono text-slate-400">
              100% Open-Source Zero Trust · GnuPG (OpenPGP RFC 4880/9580) · WireGuard X25519 + 256-bit PQC PSK · OAuth 2.0 / OIDC
            </div>
            <h2 className="text-base font-bold text-slate-100 mt-0.5 flex items-center gap-2">
              <Key className="w-5 h-5 text-emerald-400 shrink-0" />
              <span>GnuPG-Signed WireGuard Tunnel Provisioning with OAuth 2.0 / OIDC Identity Binding</span>
            </h2>
            <p className="text-xs text-slate-400 mt-0.5 max-w-3xl">
              Binds short-lived Curve25519 WireGuard peers to verified OAuth 2.0 identities, enforces a 256-bit PresharedKey for quantum defense-in-depth, and cryptographically signs (and optionally encrypts) every tunnel config with GnuPG.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2 shrink-0">
            {!user ? (
              <button
                type="button"
                disabled={isSigningIn}
                onClick={() => void signInWithGoogle()}
                className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-cyan-400 hover:bg-cyan-300 text-slate-950 text-xs font-semibold transition-colors whitespace-nowrap"
              >
                <LogIn className="w-3.5 h-3.5" />
                <span>Sign In with Google OAuth</span>
              </button>
            ) : (
              <div className="px-3 py-1.5 rounded-lg bg-slate-950 border border-emerald-800/70 text-xs font-mono text-emerald-300">
                OAuth Verified: {user.email}
              </div>
            )}

            <button
              type="button"
              onClick={() => void handleConnectExternalOidc()}
              className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-700 text-xs font-medium text-slate-200 transition-colors whitespace-nowrap"
            >
              <ExternalLink className="w-3.5 h-3.5 text-cyan-400" />
              <span>{oidcConnectedEmail ? `OIDC: ${oidcConnectedEmail}` : 'Connect Sovereign OIDC'}</span>
            </button>
          </div>
        </div>

        {/* Cryptographic Authority & Gateway Summary Strip */}
        <div className="grid grid-cols-1 md:grid-cols-3 gap-3 font-mono text-xs">
          <div className="p-3.5 rounded-xl bg-slate-950 border border-slate-800 space-y-1">
            <div className="text-[10px] text-slate-500">GnuPG Authority Key ID &amp; Fingerprint</div>
            <div className="text-emerald-400 font-semibold">
              {isLoading ? 'Initializing...' : `0x${authority?.keyId || '—'}`}
            </div>
            <div className="text-[10px] text-slate-400 break-all tabular-nums">
              {authority?.fingerprint || 'Generating Ed25519 OpenPGP key...'}
            </div>
          </div>

          <div className="p-3.5 rounded-xl bg-slate-950 border border-slate-800 space-y-1">
            <div className="text-[10px] text-slate-500">WireGuard Gateway (X25519 + PSK)</div>
            <div className="text-cyan-300 font-semibold">{gateway?.endpoint || 'wg-eu-par1.aegiscore.eu:51820'}</div>
            <div className="text-[10px] text-slate-400 truncate tabular-nums">
              PubKey: {gateway?.gatewayPublicKey || '—'}
            </div>
          </div>

          <div className="p-3.5 rounded-xl bg-slate-950 border border-slate-800 space-y-1">
            <div className="text-[10px] text-slate-500">OAuth 2.0 / OIDC Callback URI</div>
            <div className="text-slate-200 font-semibold">
              {oidcConfigured ? 'External OIDC Ready' : 'Google OAuth Active · OIDC Optional'}
            </div>
            <div className="text-[10px] text-slate-400 truncate" title={oidcCallbackUrl}>
              {oidcCallbackUrl || '/auth/callback'}
            </div>
          </div>
        </div>

        {feedback && (
          <div
            className={`p-3 rounded-xl border text-xs flex items-start gap-2 ${
              feedback.type === 'ok'
                ? 'bg-emerald-950/40 border-emerald-800 text-emerald-200'
                : 'bg-rose-950/40 border-rose-800 text-rose-200'
            }`}
          >
            {feedback.type === 'ok' ? (
              <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
            ) : (
              <AlertTriangle className="w-4 h-4 text-rose-400 shrink-0 mt-0.5" />
            )}
            <span>{feedback.text}</span>
          </div>
        )}
      </section>

      {/* Main Split: Provisioning Form (Left 5) + Signed Config & GPG Verifier (Right 7) */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5 items-start">
        {/* Left 5 Cols: Provision OAuth-Bound WireGuard Peer */}
        <section className="xl:col-span-5 bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
          <div className="pb-3 border-b border-slate-800">
            <h3 className="text-sm font-bold text-slate-100 flex items-center gap-2">
              <Lock className="w-4 h-4 text-cyan-400" />
              <span>Issue Ephemeral WireGuard Peer</span>
            </h3>
            <p className="text-[11px] text-slate-400 mt-0.5">
              Private key &amp; 256-bit PresharedKey are returned once and never stored on the server.
            </p>
          </div>

          <div className="space-y-3 text-xs">
            <label className="block space-y-1">
              <span className="text-slate-300 font-medium">Target Protected Enclave</span>
              <select
                value={enclave}
                onChange={(e) => setEnclave(e.target.value)}
                className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 font-mono text-slate-100 focus:outline-none focus:border-cyan-500"
              >
                <option value="Scaleway EU PostgreSQL VPC">Scaleway EU PostgreSQL VPC (10.220.10.0/24)</option>
                <option value="SCADA OT Core">SCADA OT Core (10.240.12.0/24)</option>
                <option value="OpenBSD Perimeter Bastion">OpenBSD Perimeter Bastion (10.100.1.0/24)</option>
                <option value="Linux eBPF Cluster">Linux eBPF Cluster (10.180.0.0/16)</option>
              </select>
            </label>

            <div className="grid grid-cols-2 gap-3">
              <label className="block space-y-1">
                <span className="text-slate-300 font-medium">Peer Operating System</span>
                <select
                  value={targetOs}
                  onChange={(e) => setTargetOs(e.target.value as 'OpenBSD' | 'FreeBSD' | 'Linux')}
                  className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 font-mono text-slate-100 focus:outline-none focus:border-cyan-500"
                >
                  <option value="OpenBSD">OpenBSD (ifconfig wg0)</option>
                  <option value="FreeBSD">FreeBSD (wg-quick)</option>
                  <option value="Linux">Linux Kernel WireGuard</option>
                </select>
              </label>

              <label className="block space-y-1">
                <span className="text-slate-300 font-medium">OAuth Session TTL</span>
                <select
                  value={ttlMinutes}
                  onChange={(e) => setTtlMinutes(Number(e.target.value))}
                  className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 font-mono text-slate-100 focus:outline-none focus:border-cyan-500"
                >
                  <option value={60}>1 Hour (Break-Glass)</option>
                  <option value={240}>4 Hours (Standard Shift)</option>
                  <option value={480}>8 Hours (Full Day)</option>
                  <option value={1440}>24 Hours (Max)</option>
                </select>
              </label>
            </div>

            <div className="space-y-1.5">
              <div className="flex items-center justify-between gap-2">
                <span className="text-slate-300 font-medium">
                  Optional: Encrypt Config to Operator GnuPG Public Key
                </span>
                <button
                  type="button"
                  disabled={isGeneratingClientGpg}
                  onClick={() => void handleGenerateClientGpgKey()}
                  className="text-[11px] font-mono text-cyan-300 hover:text-cyan-200 underline underline-offset-2"
                >
                  {isGeneratingClientGpg ? 'Generating...' : 'Generate Local GPG Keypair'}
                </button>
              </div>
              <textarea
                rows={4}
                value={clientPgpPublicKey}
                onChange={(e) => setClientPgpPublicKey(e.target.value)}
                placeholder="Paste -----BEGIN PGP PUBLIC KEY BLOCK----- (optional — leaves config GnuPG clearsigned if blank)"
                className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 font-mono text-[11px] text-slate-200 placeholder-slate-500 focus:outline-none focus:border-cyan-500"
              />
              {clientPgpPrivateKeyGenerated && (
                <div className="flex items-center justify-between text-[11px] font-mono text-emerald-400">
                  <span>Local browser GPG keypair ready for E2E encryption</span>
                  <button
                    type="button"
                    onClick={() =>
                      downloadFile('operator-private-key.gpg.asc', clientPgpPrivateKeyGenerated)
                    }
                    className="underline text-cyan-300 hover:text-cyan-200"
                  >
                    Save Private Key (.asc)
                  </button>
                </div>
              )}
            </div>

            <button
              type="button"
              disabled={isProvisioning}
              onClick={() => void handleProvisionTunnel()}
              className="w-full inline-flex items-center justify-center gap-2 py-2.5 px-4 rounded-lg bg-emerald-500 hover:bg-emerald-400 disabled:opacity-60 text-slate-950 font-semibold text-xs transition-colors"
            >
              {isProvisioning ? (
                <RefreshCw className="w-3.5 h-3.5 animate-spin" />
              ) : (
                <ShieldCheck className="w-4 h-4" />
              )}
              <span>
                {isProvisioning
                  ? 'Signing & Generating X25519 Keys...'
                  : 'Generate OAuth-Bound WireGuard Tunnel'}
              </span>
            </button>
          </div>

          {/* Authority Public Key Export */}
          {authority && (
            <div className="pt-3 border-t border-slate-800 flex items-center justify-between gap-2 text-xs">
              <span className="text-slate-400 font-mono text-[11px]">
                Import into <code className="text-slate-200">gpg --import</code> to verify offline
              </span>
              <button
                type="button"
                onClick={() =>
                  downloadFile('aegiscore-ztna-authority.pub.asc', authority.publicKeyArmored)
                }
                className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-700 text-[11px] font-mono text-cyan-300 shrink-0"
              >
                <Download className="w-3.5 h-3.5" />
                <span>Authority .pub.asc</span>
              </button>
            </div>
          )}
        </section>

        {/* Right 7 Cols: Generated GnuPG-Signed WireGuard Config & Offline Signature Verifier */}
        <div className="xl:col-span-7 space-y-5">
          <section className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2 pb-3 border-b border-slate-800">
              <div>
                <h3 className="text-sm font-bold text-slate-100 flex items-center gap-2">
                  <Terminal className="w-4 h-4 text-cyan-400" />
                  <span>Generated WireGuard + GnuPG Artifact</span>
                </h3>
                <p className="text-[11px] text-slate-400 mt-0.5">
                  {provisioned
                    ? `${provisioned.peer.peerId} · ${provisioned.peer.assignedTunnelIp} · Expires ${provisioned.peer.expiresAtUtc.slice(11, 19)} UTC`
                    : 'Provision a tunnel on the left to generate real X25519 keys & GnuPG ASCII-armored output'}
                </p>
              </div>

              {provisioned && (
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={() => copyText('artifact', activeTextToDisplay)}
                    className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-700 text-[11px] font-mono text-slate-200"
                  >
                    {copiedId === 'artifact' ? (
                      <Check className="w-3 h-3 text-emerald-400" />
                    ) : (
                      <Copy className="w-3 h-3" />
                    )}
                    <span>{copiedId === 'artifact' ? 'Copied' : 'Copy'}</span>
                  </button>
                  <button
                    type="button"
                    onClick={() =>
                      downloadFile(
                        activeOutputTab === 'wg_plain'
                          ? `${provisioned.peer.peerId.toLowerCase()}.conf`
                          : `${provisioned.peer.peerId.toLowerCase()}.conf.asc`,
                        activeTextToDisplay
                      )
                    }
                    className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-cyan-400 hover:bg-cyan-300 text-slate-950 text-[11px] font-semibold"
                  >
                    <Download className="w-3 h-3" />
                    <span>Download</span>
                  </button>
                </div>
              )}
            </div>

            {provisioned ? (
              <>
                <div className="flex flex-wrap items-center gap-1 p-1 bg-slate-950 border border-slate-800 rounded-lg text-xs font-mono">
                  {[
                    { id: 'pgp_signed', label: 'GnuPG Signed (.asc)' },
                    { id: 'wg_plain', label: 'WireGuard wg0.conf' },
                    { id: 'os_cli', label: `${provisioned.peer.targetOs} CLI` },
                    ...(provisioned.pgpEncryptedConfig
                      ? [{ id: 'pgp_encrypted', label: 'PGP Encrypted (.asc)' }]
                      : []),
                  ].map((tab) => (
                    <button
                      key={tab.id}
                      type="button"
                      onClick={() => setActiveOutputTab(tab.id as typeof activeOutputTab)}
                      className={`px-3 py-1.5 rounded-md transition-colors whitespace-nowrap ${
                        activeOutputTab === tab.id
                          ? 'bg-slate-800 text-cyan-300 font-semibold'
                          : 'text-slate-400 hover:text-slate-200'
                      }`}
                    >
                      {tab.label}
                    </button>
                  ))}
                </div>

                <pre className="p-3.5 rounded-xl bg-slate-950 border border-slate-800 text-[11px] font-mono text-emerald-300 overflow-x-auto max-h-72 leading-relaxed">
                  {activeTextToDisplay}
                </pre>
              </>
            ) : (
              <div className="p-6 rounded-xl bg-slate-950 border border-slate-800 text-center text-xs text-slate-400">
                Click <strong className="text-slate-200">Generate OAuth-Bound WireGuard Tunnel</strong> to create a real Curve25519 WireGuard configuration signed with AegisCore&apos;s OpenPGP authority key.
              </div>
            )}
          </section>

          {/* Live GnuPG Signature Verifier */}
          <section className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-3">
            <div className="flex items-center justify-between gap-2">
              <h3 className="text-xs font-bold text-slate-100 flex items-center gap-1.5">
                <Fingerprint className="w-4 h-4 text-emerald-400" />
                <span>Live GnuPG / OpenPGP Signature Verifier</span>
              </h3>
              <button
                type="button"
                disabled={isVerifyingPgp || !verifyInput.trim()}
                onClick={() => void handleVerifyPgpSignature()}
                className="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 disabled:opacity-50 border border-slate-700 text-xs font-medium text-slate-100"
              >
                {isVerifyingPgp ? 'Verifying...' : 'Verify OpenPGP Signature'}
              </button>
            </div>

            <textarea
              rows={3}
              value={verifyInput}
              onChange={(e) => setVerifyInput(e.target.value)}
              placeholder="Paste any -----BEGIN PGP SIGNED MESSAGE----- block (auto-populated when you issue a tunnel)..."
              className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 font-mono text-[11px] text-slate-200 placeholder-slate-500 focus:outline-none focus:border-cyan-500"
            />

            {verifyResult && (
              <div
                className={`p-3 rounded-lg border text-xs font-mono flex items-center gap-2 ${
                  verifyResult.valid
                    ? 'bg-emerald-950/40 border-emerald-800 text-emerald-300'
                    : 'bg-rose-950/40 border-rose-800 text-rose-300'
                }`}
              >
                {verifyResult.valid ? (
                  <ShieldCheck className="w-4 h-4 text-emerald-400 shrink-0" />
                ) : (
                  <ShieldAlert className="w-4 h-4 text-rose-400 shrink-0" />
                )}
                <span>{verifyResult.message}</span>
              </div>
            )}
          </section>
        </div>
      </div>

      {/* Active OAuth-Bound WireGuard Peer Registry */}
      <section className="bg-slate-900 border border-slate-800 rounded-xl overflow-hidden">
        <div className="px-5 py-3.5 border-b border-slate-800 flex items-center justify-between">
          <div>
            <h3 className="text-sm font-bold text-slate-100">
              Active OAuth-Bound WireGuard Peers ({peers.filter((p) => p.status === 'ACTIVE').length} Active)
            </h3>
            <p className="text-[11px] text-slate-400">
              Server stores only peer public keys and OAuth bindings — client private keys are never retained
            </p>
          </div>
          <button
            type="button"
            onClick={() => void fetchStatus()}
            className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-700 text-[11px] font-mono text-slate-300"
          >
            <RefreshCw className="w-3 h-3" />
            <span>Refresh</span>
          </button>
        </div>

        <div className="overflow-x-auto font-mono text-xs">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="bg-slate-950 border-b border-slate-800 text-[11px] text-slate-400">
                <th className="py-2.5 px-4">Peer ID &amp; OAuth Identity</th>
                <th className="py-2.5 px-4">Enclave &amp; OS</th>
                <th className="py-2.5 px-4">Tunnel IP</th>
                <th className="py-2.5 px-4">X25519 Public Key</th>
                <th className="py-2.5 px-4">Security</th>
                <th className="py-2.5 px-4 text-right">Status / Revoke</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/80">
              {peers.length === 0 ? (
                <tr>
                  <td colSpan={6} className="py-6 px-4 text-center text-slate-400 font-sans">
                    No OAuth-bound WireGuard peers issued yet in this session.
                  </td>
                </tr>
              ) : (
                peers.map((p) => (
                  <tr key={p.peerId} className="hover:bg-slate-800/40">
                    <td className="py-2.5 px-4">
                      <div className="font-semibold text-slate-100">{p.peerId}</div>
                      <div className="text-[10px] text-cyan-300">{p.oauthEmail}</div>
                    </td>
                    <td className="py-2.5 px-4">
                      <div className="text-slate-200">{p.enclave}</div>
                      <div className="text-[10px] text-slate-400">{p.targetOs}</div>
                    </td>
                    <td className="py-2.5 px-4 text-emerald-400 tabular-nums whitespace-nowrap">
                      {p.assignedTunnelIp}
                    </td>
                    <td className="py-2.5 px-4 text-slate-400 max-w-[160px] truncate tabular-nums">
                      {p.peerPublicKey}
                    </td>
                    <td className="py-2.5 px-4 text-[10px] text-slate-300 whitespace-nowrap">
                      256-bit PSK · GnuPG Signed{p.pgpEncryptedToClient ? ' + E2E Enc' : ''}
                    </td>
                    <td className="py-2.5 px-4 text-right whitespace-nowrap">
                      {p.status === 'ACTIVE' ? (
                        <button
                          type="button"
                          onClick={() => void handleRevokePeer(p.peerId)}
                          className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-rose-950/70 hover:bg-rose-900 border border-rose-800 text-rose-300 text-[10px] font-semibold"
                        >
                          <Trash2 className="w-3 h-3" />
                          <span>Revoke</span>
                        </button>
                      ) : (
                        <span className="text-slate-500 font-semibold">REVOKED</span>
                      )}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
};
