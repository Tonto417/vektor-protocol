import React, { useCallback, useEffect, useState } from 'react';
import {
  CheckCircle2,
  Fingerprint,
  RotateCcw,
  ShieldAlert,
  ShieldCheck,
  UserCheck,
  Users,
  Zap,
} from 'lucide-react';
import { shortenHash } from '../protocol/crypto';
import {
  getOrCreateSessionDeviceKey,
  probeWebAuthnSupport,
  signDeviceChallenge,
} from '../protocol/deviceKey';
import {
  generateZkRingVoteProof,
  getOrCreateBrowserZkSecret,
} from '../protocol/zkProof';
import type {
  IdentityAuditReport,
  IdentityClusterSnapshot,
  IdentityCredentialPublic,
} from '../../server/identityTypes';

interface IdentityDefensePanelProps {
  activeWalletAddress: string;
  activeWalletLabel: string;
  activeWalletBalanceVkt: number;
  onSnapshotLoaded?: (cred: IdentityCredentialPublic | null) => void;
}

const TIER_LABEL: Record<string, string> = {
  unverified: 'Unverified',
  device_bound: 'Tier 1 · Device-Bound',
  verified_person: 'Tier 2 · Verified Person',
  steward: 'Tier 3 · Steward',
};

const TIER_COLOR: Record<string, string> = {
  unverified: 'text-slate-500 dark:text-slate-400',
  device_bound: 'text-amber-700 dark:text-amber-400',
  verified_person: 'text-emerald-700 dark:text-emerald-400',
  steward: 'text-blue-700 dark:text-blue-400',
};

export const IdentityDefensePanel: React.FC<IdentityDefensePanelProps> = ({
  activeWalletAddress,
  activeWalletLabel,
  activeWalletBalanceVkt,
  onSnapshotLoaded,
}) => {
  const [snapshot, setSnapshot] = useState<IdentityClusterSnapshot | null>(null);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [auditReport, setAuditReport] = useState<
    (IdentityAuditReport & { auditedCredCount: number }) | null
  >(null);
  const [confirmReset, setConfirmReset] = useState(false);

  // Verification wizard fields
  const [displayAlias, setDisplayAlias] = useState(activeWalletLabel || 'Primary Wallet');
  const [identityHandle, setIdentityHandle] = useState('');
  const [includeBond, setIncludeBond] = useState(true);
  const [lastVerifiedHandle, setLastVerifiedHandle] = useState<string | null>(null);

  // Attack simulation config
  const [simWallets, setSimWallets] = useState<5 | 10>(5);
  const [simStake, setSimStake] = useState(10000);
  const [expandedCredId, setExpandedCredId] = useState<string | null>(null);

  // Client-side ZK secret commitment + external OAuth state
  const [zkCommitmentHex, setZkCommitmentHex] = useState<string | null>(null);
  const [oauthProviders, setOauthProviders] = useState<{
    github: { configured: boolean };
    google: { configured: boolean };
    redirectUri: string;
  } | null>(null);
  const [oauthStatus, setOauthStatus] = useState<{
    connected: boolean;
    provider: 'github' | 'google' | null;
    maskedLabel: string | null;
  }>({ connected: false, provider: null, maskedLabel: null });
  const [oauthConnecting, setOauthConnecting] = useState(false);
  const [lastZkResult, setLastZkResult] = useState<{
    nullifierHex: string;
    ringSize: number;
    genMs: number;
    verifyMs: number;
    choice: string;
  } | null>(null);
  const popupRef = React.useRef<Window | null>(null);
  const pollTimerRef = React.useRef<number | null>(null);

  const webAuthnStatus = probeWebAuthnSupport();

  const applySnapshot = useCallback(
    (next: IdentityClusterSnapshot) => {
      setSnapshot(next);
      const match =
        next.credentials.find(
          (c) => c.status === 'active' && c.linkedAddresses.includes(activeWalletAddress)
        ) ?? null;
      onSnapshotLoaded?.(match);
    },
    [activeWalletAddress, onSnapshotLoaded]
  );

  const fetchState = useCallback(async () => {
    try {
      const res = await fetch('/api/identity/state');
      if (!res.ok) return;
      const data = (await res.json()) as IdentityClusterSnapshot;
      applySnapshot(data);
    } catch {
      setError('Could not reach the identity verification service.');
    } finally {
      setLoading(false);
    }
  }, [applySnapshot]);

  const fetchOAuthState = useCallback(async () => {
    try {
      const [pRes, sRes] = await Promise.all([
        fetch('/api/auth/providers', { credentials: 'include' }),
        fetch('/api/auth/status', { credentials: 'include' }),
      ]);
      if (pRes.ok) setOauthProviders(await pRes.json());
      if (sRes.ok) setOauthStatus(await sRes.json());
    } catch {
      // Ignore transient network errors
    }
  }, []);

  useEffect(() => {
    fetchState();
    fetchOAuthState();
    getOrCreateBrowserZkSecret('primary-zk-identity')
      .then((secret) => setZkCommitmentHex(secret.commitmentHex))
      .catch(() => setZkCommitmentHex(null));
  }, [fetchState, fetchOAuthState]);

  useEffect(() => {
    const stopPolling = () => {
      if (pollTimerRef.current !== null) {
        window.clearInterval(pollTimerRef.current);
        pollTimerRef.current = null;
      }
    };
    const handleMessage = (event: MessageEvent) => {
      if (event.origin !== window.location.origin) return;
      if (!popupRef.current || event.source !== popupRef.current) return;
      if (event.data?.type === 'OAUTH_AUTH_SUCCESS') {
        stopPolling();
        popupRef.current = null;
        setOauthConnecting(false);
        setError(null);
        setNotice('External identity verified via OAuth! Click Verify Wallet Identity to bind your ZK commitment.');
        fetchOAuthState();
      } else if (event.data?.type === 'OAUTH_AUTH_ERROR') {
        stopPolling();
        popupRef.current = null;
        setOauthConnecting(false);
        setError(event.data.error || 'External identity verification failed.');
      }
    };
    window.addEventListener('message', handleMessage);
    return () => {
      window.removeEventListener('message', handleMessage);
      stopPolling();
    };
  }, [fetchOAuthState]);

  useEffect(() => {
    if (activeWalletLabel) setDisplayAlias(activeWalletLabel);
  }, [activeWalletLabel]);

  const myCredential =
    snapshot?.credentials.find((c) => c.linkedAddresses.includes(activeWalletAddress)) ?? null;

  const handleVerifyWallet = async (overrideHandle?: string, slotId = 'primary-session-key') => {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const handleToUse = (overrideHandle ?? identityHandle).trim();
      const targetAddr = overrideHandle
        ? `vkt1dup${Math.random().toString(16).slice(2, 14)}`
        : activeWalletAddress;

      // 1. Obtain single-use cryptographic challenge nonce from server
      const chRes = await fetch('/api/identity/challenge', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ walletAddress: targetAddr }),
      });
      const chData = await chRes.json();
      if (!chRes.ok || !chData.challengeId || !chData.message) {
        setError(chData?.error ?? 'Failed to obtain device challenge.');
        return;
      }

      // 2. Generate/reuse real non-extractable ECDSA P-256 browser WebCrypto key and sign nonce
      const keyHandle = await getOrCreateSessionDeviceKey(slotId);
      const signatureHex = await signDeviceChallenge(keyHandle, chData.message);
      const zkSecret = overrideHandle
        ? null
        : await getOrCreateBrowserZkSecret('primary-zk-identity');

      // 3. Submit signed proof + public ZK commitment (secret scalar NEVER leaves browser!)
      const verifyRes = await fetch('/api/identity/verify', {
        method: 'POST',
        credentials: 'include',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          walletAddress: targetAddr,
          displayAlias: overrideHandle ? 'Duplicate Alias Probe' : displayAlias.trim() || 'Verified User',
          challengeId: chData.challengeId,
          devicePublicKeyHex: keyHandle.publicKeyHex,
          deviceSignatureHex: signatureHex,
          deviceBindingType: keyHandle.bindingType,
          identityHandle: handleToUse || undefined,
          stakeBondVkt: includeBond ? 100 : 0,
          zkCommitmentHex: zkSecret?.commitmentHex,
        }),
      });
      const verifyData = await verifyRes.json();
      if (verifyData?.snapshot) applySnapshot(verifyData.snapshot);

      if (!verifyRes.ok) {
        setError(verifyData?.error ?? 'Identity verification rejected.');
        return;
      }

      if (handleToUse) setLastVerifiedHandle(handleToUse);
      setNotice(
        `Issued ${TIER_LABEL[verifyData.credential.tier] ?? verifyData.credential.tier} credential (trust ${verifyData.credential.trustScore}/100) signed by cluster Ed25519 issuer.`
      );
      setIdentityHandle('');
    } catch {
      setError('Browser WebCrypto signing or verification request failed.');
    } finally {
      setBusy(false);
    }
  };

  const handleConnectOAuth = async (provider: 'github' | 'google') => {
    setError(null);
    setOauthConnecting(true);
    try {
      const res = await fetch(`/api/auth/url?provider=${provider}`, { credentials: 'include' });
      const data = await res.json();
      if (!res.ok || !data?.url) {
        setOauthConnecting(false);
        setError(data?.error ?? 'Could not initialize external OAuth flow.');
        return;
      }
      const popup = window.open(data.url, 'oauth_popup', 'width=600,height=700');
      if (!popup) {
        setOauthConnecting(false);
        setError('Please allow popups for this site to connect your external identity.');
        return;
      }
      popupRef.current = popup;
      if (pollTimerRef.current !== null) window.clearInterval(pollTimerRef.current);
      pollTimerRef.current = window.setInterval(async () => {
        if (!popup.closed) return;
        if (pollTimerRef.current !== null) window.clearInterval(pollTimerRef.current);
        pollTimerRef.current = null;
        popupRef.current = null;
        setOauthConnecting(false);
        await fetchOAuthState();
      }, 500);
    } catch {
      setOauthConnecting(false);
      setError('Failed to open external identity provider popup.');
    }
  };

  const handleDisconnectOAuth = async () => {
    try {
      await fetch('/api/auth/logout', { method: 'POST', credentials: 'include' });
      setOauthStatus({ connected: false, provider: null, maskedLabel: null });
      setNotice('Disconnected external OAuth identity session.');
    } catch {
      setError('Could not disconnect external identity session.');
    }
  };

  const handleCastZkAnonymousVote = async (choice: 'for' | 'against') => {
    const ring = snapshot?.zkCommitmentRing ?? [];
    if (ring.length < 2) {
      setError('Anonymity ring requires at least 2 verified commitments.');
      return;
    }
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const secret = await getOrCreateBrowserZkSecret('primary-zk-identity');
      if (!ring.includes(secret.commitmentHex.toLowerCase())) {
        setError('Verify this wallet first so your public Ristretto255 commitment enters the active anonymity ring.');
        return;
      }
      const t0 = performance.now();
      const zkProof = generateZkRingVoteProof({
        secretScalarHex: secret.secretScalarHex,
        proposalId: 'PROP-QV-101',
        choice,
        ringCommitments: ring,
      });
      const genMs = Math.round((performance.now() - t0) * 100) / 100;
      const stakeToCommit = Math.max(100, Math.round(activeWalletBalanceVkt * 0.25));

      const res = await fetch('/api/identity/zk-vote', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          proposalId: 'PROP-QV-101',
          choice,
          stakeVkt: stakeToCommit,
          zkProof,
        }),
      });
      const data = await res.json();
      if (data?.snapshot) applySnapshot(data.snapshot);
      if (!res.ok) {
        setError(data?.error ?? 'Anonymous ZK vote rejected.');
        return;
      }
      setLastZkResult({
        nullifierHex: zkProof.nullifierHex,
        ringSize: ring.length,
        genMs,
        verifyMs: data.verifyMs ?? 0,
        choice,
      });
      setNotice(
        `Anonymous ZK vote (${choice.toUpperCase()}) verified in ${data.verifyMs ?? 0}ms across 1-of-${ring.length} humans — no wallet or identity ID sent!`
      );
    } catch {
      setError('Could not generate or verify client-side Ristretto255 ZK proof.');
    } finally {
      setBusy(false);
    }
  };

  const handleTestDuplicateAlias = async () => {
    const base = (lastVerifiedHandle || 'steward.helix@vektor.network').trim().toLowerCase();
    const [local, domain] = base.includes('@') ? base.split('@') : [base, 'vektor.network'];
    const isGmail = domain === 'gmail.com' || domain === 'googlemail.com';
    const spoofedLocal = isGmail
      ? `${local.replace(/\./g, '').split('').join('.')}+sybil`
      : `${local.split('+')[0]}+sybil`;
    const aliasTrick = `${spoofedLocal}@${isGmail ? 'googlemail.com' : domain}`;
    await handleVerifyWallet(aliasTrick, `dup-probe-${Date.now()}`);
  };

  const handleSimulateSybil = async () => {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const res = await fetch('/api/identity/simulate-sybil', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          proposalId: 'PROP-QV-101',
          walletCount: simWallets,
          totalStakeVkt: simStake,
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        setError(data?.error ?? 'Simulation failed.');
        return;
      }
      if (data.snapshot) applySnapshot(data.snapshot);
      const r = data.report;
      setNotice(
        `Blocked ${r.walletsBlocked} Sybil wallets: Naive QV gave ${r.naiveVotingPower} VP (${r.amplificationRatio}×); Vektor held attacker to ${r.shieldedVotingPower} VP.`
      );
    } catch {
      setError('Could not run Sybil split attack simulation.');
    } finally {
      setBusy(false);
    }
  };

  const handleCastShieldedVote = async (
    proposalId: string,
    choice: 'for' | 'against' | 'abstain'
  ) => {
    if (!myCredential || myCredential.status !== 'active') {
      setError('Verify your wallet identity first to cast a nullifier-shielded quadratic vote.');
      return;
    }
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const stakeToCommit = Math.max(100, Math.round(activeWalletBalanceVkt * 0.25));
      const res = await fetch('/api/identity/vote', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          proposalId,
          credentialId: myCredential.credentialId,
          walletAddress: activeWalletAddress,
          stakeVkt: stakeToCommit,
          choice,
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        setError(data?.error ?? 'Vote rejected.');
        return;
      }
      if (data.snapshot) applySnapshot(data.snapshot);
      setNotice(
        data.collapsed
          ? `Ballot collapsed under existing human nullifier (${data.ballot.shieldedVp} VP).`
          : `Cast nullifier-protected ${choice.toUpperCase()} vote (${data.ballot.shieldedVp} VP from ${stakeToCommit.toLocaleString()} VKT).`
      );
    } catch {
      setError('Failed to submit shielded quadratic vote.');
    } finally {
      setBusy(false);
    }
  };

  const handleVouch = async (targetCredentialId: string, targetAlias: string) => {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      // Find a qualified steward/high-trust voucher that hasn't vouched yet
      const target = snapshot?.credentials.find((c) => c.credentialId === targetCredentialId);
      const sponsor = snapshot?.credentials.find(
        (c) =>
          c.status === 'active' &&
          c.credentialId !== targetCredentialId &&
          c.trustScore >= 75 &&
          !target?.vouchers.some((v) => v.voucherCredentialId === c.credentialId)
      );
      if (!sponsor) {
        setError('No remaining eligible voucher with trust score ≥75 available for this identity.');
        return;
      }
      const res = await fetch('/api/identity/vouch', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          voucherCredentialId: sponsor.credentialId,
          targetCredentialId,
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        setError(data?.error ?? 'Vouch request failed.');
        return;
      }
      if (data.snapshot) applySnapshot(data.snapshot);
      setNotice(`${sponsor.displayAlias} vouched for ${targetAlias} (+15 trust score).`);
    } catch {
      setError('Failed to record social voucher attestation.');
    } finally {
      setBusy(false);
    }
  };

  const handleSlashCredential = async (credentialId: string, alias: string) => {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const res = await fetch('/api/identity/slash', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          credentialId,
          reason: 'Confirmed Sybil duplicate attestation',
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        setError(data?.error ?? 'Could not slash credential.');
        return;
      }
      if (data.snapshot) applySnapshot(data.snapshot);
      setNotice(
        `Slashed ${alias} (${data.slashedBondVkt} VKT bond burned) and penalized sponsoring vouchers.`
      );
    } catch {
      setError('Failed to execute identity slashing.');
    } finally {
      setBusy(false);
    }
  };

  const handleAudit = async () => {
    setBusy(true);
    setError(null);
    try {
      const res = await fetch('/api/identity/audit', { method: 'POST' });
      const data = (await res.json()) as IdentityAuditReport;
      setAuditReport({
        ...data,
        auditedCredCount: snapshot?.credentials.length ?? data.credentialsVerified,
      });
    } catch {
      setError('Could not run Ed25519 identity credential audit.');
    } finally {
      setBusy(false);
    }
  };

  const handleReset = async () => {
    if (!confirmReset) {
      setConfirmReset(true);
      window.setTimeout(() => setConfirmReset(false), 4000);
      return;
    }
    setConfirmReset(false);
    setBusy(true);
    setAuditReport(null);
    setError(null);
    setNotice(null);
    try {
      const res = await fetch('/api/identity/reset', { method: 'POST' });
      const data = await res.json();
      if (data?.snapshot) applySnapshot(data.snapshot);
      setLastVerifiedHandle(null);
      setNotice('Identity registry wiped and re-seeded with genesis steward credentials.');
    } catch {
      setError('Failed to reset identity registry.');
    } finally {
      setBusy(false);
    }
  };

  if (loading || !snapshot) {
    return (
      <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-10 text-center text-sm text-slate-500 dark:text-slate-400">
        Loading Proof-of-Personhood identity registry…
      </div>
    );
  }

  const activeProposal = snapshot.proposals[0];
  const sim = snapshot.lastSimulation;

  return (
    <div className="space-y-6">
      {/* Toolbar */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="text-xs font-mono text-slate-500 dark:text-slate-400">
          PoP Issuer: {shortenHash(snapshot.issuerPeerId, 12, 6)} · WebAuthn:{' '}
          {webAuthnStatus === 'available' ? 'supported' : 'iframe-restricted (using ECDSA P-256)'}
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            disabled={busy}
            onClick={handleAudit}
            className="px-3.5 py-2 text-xs font-medium bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 text-slate-900 dark:text-slate-100 rounded-lg inline-flex items-center gap-1.5 whitespace-nowrap cursor-pointer disabled:opacity-50"
          >
            <ShieldCheck className="w-3.5 h-3.5" />
            Audit Credentials
          </button>
          <button
            type="button"
            disabled={busy}
            onClick={handleSimulateSybil}
            className="px-3.5 py-2 text-xs font-medium bg-blue-700 hover:bg-blue-800 text-white rounded-lg inline-flex items-center gap-1.5 whitespace-nowrap cursor-pointer disabled:opacity-50"
          >
            <Zap className="w-3.5 h-3.5" />
            Simulate {simWallets}-Wallet Sybil
          </button>
          <button
            type="button"
            disabled={busy}
            onClick={handleReset}
            className={`px-3.5 py-2 text-xs font-medium border rounded-lg inline-flex items-center gap-1.5 whitespace-nowrap cursor-pointer disabled:opacity-50 ${
              confirmReset
                ? 'bg-red-700 hover:bg-red-800 border-red-700 text-white'
                : 'bg-white dark:bg-slate-900 border-slate-300 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 text-slate-800 dark:text-slate-200'
            }`}
          >
            <RotateCcw className="w-3.5 h-3.5" />
            {confirmReset ? 'Confirm Reset' : 'Reset Registry'}
          </button>
        </div>
      </div>

      {/* Feedback banners */}
      {error && (
        <div
          role="alert"
          className="text-xs px-4 py-2.5 rounded-lg border bg-red-50 dark:bg-red-950/40 border-red-200 dark:border-red-900 text-red-800 dark:text-red-300"
        >
          {error}
        </div>
      )}
      {notice && (
        <div
          role="status"
          className="text-xs px-4 py-2.5 rounded-lg border bg-slate-900 dark:bg-slate-100 text-white dark:text-slate-900 border-slate-900 dark:border-slate-100"
        >
          {notice}
        </div>
      )}
      {auditReport && (() => {
        const isStale = snapshot.credentials.length !== auditReport.auditedCredCount;
        return (
          <div
            role="status"
            className={`flex flex-wrap items-center justify-between gap-3 px-4 py-3 rounded-xl border text-xs ${
              !auditReport.ok
                ? 'bg-red-50 dark:bg-red-950/40 border-red-200 dark:border-red-900 text-red-900 dark:text-red-200'
                : isStale
                ? 'bg-slate-50 dark:bg-slate-800/60 border-slate-200 dark:border-slate-700 text-slate-800 dark:text-slate-200'
                : 'bg-emerald-50 dark:bg-emerald-950/40 border-emerald-200 dark:border-emerald-900 text-emerald-900 dark:text-emerald-200'
            }`}
          >
            <div className="flex items-center gap-2 font-medium">
              {auditReport.ok ? (
                <CheckCircle2 className="w-4 h-4 shrink-0" />
              ) : (
                <ShieldAlert className="w-4 h-4 shrink-0" />
              )}
              <span>
                {!auditReport.ok
                  ? `Audit flagged ${auditReport.anomalies.length} issue(s): ${auditReport.anomalies[0]}`
                  : isStale
                  ? `Verified ${auditReport.credentialsVerified} credentials (registry updated since audit).`
                  : 'All Ed25519 credentials, device fingerprints, and HMAC nullifiers verified unique.'}
              </span>
            </div>
            <div className="flex items-center gap-3 font-mono tabular-nums">
              <span>
                {auditReport.ed25519SignaturesValid} Ed25519 sigs ·{' '}
                {auditReport.uniqueNullifiersVerified} nullifiers ·{' '}
                {auditReport.zkCommitmentsVerified ?? 0} ZK commitments ·{' '}
                {auditReport.voteNullifiersVerified} vote locks
              </span>
              {isStale && (
                <button
                  type="button"
                  onClick={handleAudit}
                  className="font-sans font-medium underline underline-offset-2 text-blue-700 dark:text-blue-400 cursor-pointer"
                >
                  Re-audit
                </button>
              )}
            </div>
          </div>
        );
      })()}

      {/* 4-column status strip */}
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 border border-slate-200 dark:border-slate-800 rounded-xl bg-white dark:bg-slate-900 divide-y sm:divide-y-0 sm:divide-x divide-slate-200 dark:divide-slate-800">
        <div className="p-4">
          <div className="text-xs text-slate-500 dark:text-slate-400">Your Identity Tier</div>
          <div
            className={`text-lg font-semibold mt-1 ${
              myCredential ? TIER_COLOR[myCredential.tier] : TIER_COLOR.unverified
            }`}
          >
            {myCredential ? TIER_LABEL[myCredential.tier] : 'Unverified'}
          </div>
          <div className="text-xs text-slate-500 dark:text-slate-400 mt-0.5 font-mono tabular-nums">
            {myCredential
              ? `Trust ${myCredential.trustScore}/100 · ${myCredential.bondVkt} VKT bond`
              : 'Blocked from shielded QV ballots'}
          </div>
        </div>
        <div className="p-4">
          <div className="text-xs text-slate-500 dark:text-slate-400">Verified Unique Humans</div>
          <div className="font-mono tabular-nums text-xl font-semibold text-slate-900 dark:text-slate-100 mt-1">
            {snapshot.stats.verifiedHumans}
          </div>
          <div className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
            {snapshot.stats.stewardCount} stewards · {snapshot.stats.deviceBoundCount} device-bound
          </div>
        </div>
        <div className="p-4">
          <div className="text-xs text-slate-500 dark:text-slate-400">Sybil Attempts Blocked</div>
          <div className="font-mono tabular-nums text-xl font-semibold text-slate-900 dark:text-slate-100 mt-1">
            {snapshot.stats.sybilAttacksBlocked}
          </div>
          <div className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
            Duplicate aliases &amp; device keys
          </div>
        </div>
        <div className="p-4">
          <div className="text-xs text-slate-500 dark:text-slate-400">Amplification Prevented</div>
          <div className="font-mono tabular-nums text-xl font-semibold text-slate-900 dark:text-slate-100 mt-1">
            +{snapshot.stats.amplificationPreventedVp.toLocaleString()} VP
          </div>
          <div className="text-xs text-slate-500 dark:text-slate-400 mt-0.5 font-mono tabular-nums">
            {snapshot.stats.totalSlashedBondVkt.toLocaleString()} VKT slashed bonds
          </div>
        </div>
      </div>

      {/* Verification Wizard + Live Sybil Attack Simulator */}
      <div className="grid grid-cols-1 xl:grid-cols-2 gap-6">
        {/* Identity Verification Wizard */}
        <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 space-y-4">
          <div className="flex items-start gap-3">
            <Fingerprint className="w-5 h-5 text-blue-700 dark:text-blue-400 shrink-0 mt-0.5" />
            <div>
              <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                Verify Wallet Identity
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                Binds a non-extractable browser ECDSA P-256 device key, salted HMAC-SHA256 identity nullifier, and refundable bond. Plaintext emails are never stored.
              </p>
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div>
              <label
                htmlFor="pop-alias"
                className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1"
              >
                Display Label
              </label>
              <input
                id="pop-alias"
                type="text"
                value={displayAlias}
                onChange={(e) => setDisplayAlias(e.target.value)}
                placeholder="Primary Wallet"
                className="w-full px-3 py-2 text-sm bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded-lg text-slate-900 dark:text-slate-100"
              />
            </div>
            <div>
              <label
                htmlFor="pop-handle"
                className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1"
              >
                Unique Email or Handle
              </label>
              <input
                id="pop-handle"
                type="text"
                value={identityHandle}
                onChange={(e) => setIdentityHandle(e.target.value)}
                placeholder="you@example.com"
                className="w-full px-3 py-2 text-sm bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded-lg text-slate-900 dark:text-slate-100"
              />
            </div>
          </div>

          <label className="flex items-center gap-2 text-xs text-slate-700 dark:text-slate-300 cursor-pointer">
            <input
              type="checkbox"
              checked={includeBond}
              onChange={(e) => setIncludeBond(e.target.checked)}
              className="rounded border-slate-300 dark:border-slate-700"
            />
            Lock 100 VKT refundable anti-Sybil bond (+15 trust score; slashed on fraud)
          </label>

          <div className="flex flex-wrap items-center gap-2 pt-1">
            <button
              type="button"
              disabled={busy || Boolean(myCredential && myCredential.status === 'active')}
              onClick={() => handleVerifyWallet()}
              className="px-4 py-2 text-xs font-medium bg-blue-700 hover:bg-blue-800 text-white rounded-lg inline-flex items-center gap-1.5 cursor-pointer disabled:opacity-50"
            >
              <UserCheck className="w-3.5 h-3.5" />
              {myCredential && myCredential.status === 'active'
                ? 'Wallet Verified'
                : 'Sign Device Challenge & Verify'}
            </button>
            <button
              type="button"
              disabled={busy}
              onClick={handleTestDuplicateAlias}
              className="px-3.5 py-2 text-xs font-medium border border-amber-300 dark:border-amber-800 text-amber-800 dark:text-amber-300 hover:bg-amber-50 dark:hover:bg-amber-950/40 rounded-lg cursor-pointer disabled:opacity-50"
            >
              Test Alias Sybil Rejection
            </button>
          </div>
          <div className="text-xs font-mono text-slate-500 dark:text-slate-400">
            Active wallet: {shortenHash(activeWalletAddress, 14, 8)}
            {myCredential ? ` · Nullifier: ${shortenHash(myCredential.identityNullifierHash, 10, 6)}` : ''}
          </div>

          {/* External OAuth 2.0 / OIDC Identity Provider */}
          <div className="pt-3 border-t border-slate-200 dark:border-slate-800 space-y-2.5">
            <div className="flex items-center justify-between gap-2 text-xs">
              <span className="font-medium text-slate-800 dark:text-slate-200">
                External Identity Provider (OAuth 2.0 / OIDC)
              </span>
              <span className={`font-mono ${oauthStatus.connected ? 'text-emerald-700 dark:text-emerald-400' : 'text-slate-500 dark:text-slate-400'}`}>
                {oauthStatus.connected ? `Verified: ${oauthStatus.maskedLabel}` : 'Optional · No raw PII stored'}
              </span>
            </div>
            {oauthStatus.connected ? (
              <div className="flex items-center justify-between gap-2 text-xs bg-emerald-50/70 dark:bg-emerald-950/30 border border-emerald-200 dark:border-emerald-900 rounded-lg px-3 py-2">
                <span className="text-emerald-800 dark:text-emerald-300">
                  Bound to {oauthStatus.provider === 'google' ? 'Google OIDC' : 'GitHub OAuth'} ({oauthStatus.maskedLabel}).
                </span>
                <button
                  type="button"
                  onClick={handleDisconnectOAuth}
                  className="underline underline-offset-2 text-emerald-900 dark:text-emerald-200 cursor-pointer"
                >
                  Disconnect
                </button>
              </div>
            ) : (
              <div className="flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  disabled={oauthConnecting || !oauthProviders?.github.configured}
                  onClick={() => handleConnectOAuth('github')}
                  className="px-3 py-1.5 text-xs font-medium border border-slate-300 dark:border-slate-700 rounded-lg text-slate-800 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 cursor-pointer disabled:opacity-50"
                >
                  {oauthProviders?.github.configured ? 'Connect GitHub OAuth' : 'GitHub OAuth (needs secrets)'}
                </button>
                <button
                  type="button"
                  disabled={oauthConnecting || !oauthProviders?.google.configured}
                  onClick={() => handleConnectOAuth('google')}
                  className="px-3 py-1.5 text-xs font-medium border border-slate-300 dark:border-slate-700 rounded-lg text-slate-800 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 cursor-pointer disabled:opacity-50"
                >
                  {oauthProviders?.google.configured ? 'Connect Google OIDC' : 'Google OIDC (needs secrets)'}
                </button>
                <span className="text-[11px] font-mono text-slate-400 dark:text-slate-500">
                  Callback: {typeof window !== 'undefined' ? `${window.location.origin}/auth/callback` : '/auth/callback'}
                </span>
              </div>
            )}
          </div>

          {/* Client-Side Zero-Knowledge Ring Proof Voting (Ristretto255 LSAG) */}
          <div className="pt-3 border-t border-slate-200 dark:border-slate-800 space-y-2.5">
            <div className="flex items-center justify-between gap-2 text-xs">
              <span className="font-medium text-slate-800 dark:text-slate-200">
                Client-Side ZK Ring Vote (Ristretto255 LSAG)
              </span>
              <span className="font-mono text-slate-500 dark:text-slate-400">
                Ring: {snapshot.zkCommitmentRing?.length ?? 0} humans
              </span>
            </div>
            <div className="text-[11px] font-mono text-slate-500 dark:text-slate-400 break-all">
              Local ZK Commitment C = s·G:{' '}
              {zkCommitmentHex ? shortenHash(zkCommitmentHex, 14, 10) : 'initializing…'} (secret s stays in browser IndexedDB)
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                disabled={busy}
                onClick={() => handleCastZkAnonymousVote('for')}
                className="px-3 py-1.5 text-xs font-medium bg-emerald-700 hover:bg-emerald-800 text-white rounded-lg cursor-pointer disabled:opacity-50"
              >
                Cast Anonymous ZK Vote (For)
              </button>
              <button
                type="button"
                disabled={busy}
                onClick={() => handleCastZkAnonymousVote('against')}
                className="px-3 py-1.5 text-xs font-medium border border-slate-300 dark:border-slate-700 text-slate-800 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 rounded-lg cursor-pointer disabled:opacity-50"
              >
                Cast Anonymous ZK Vote (Against)
              </button>
            </div>
            {lastZkResult && (
              <div className="text-[11px] font-mono bg-emerald-50/70 dark:bg-emerald-950/30 border border-emerald-200 dark:border-emerald-900 text-emerald-900 dark:text-emerald-200 rounded-lg px-3 py-2 break-all">
                Verified LSAG Proof (1-of-{lastZkResult.ringSize}) · {lastZkResult.choice.toUpperCase()} · prove {lastZkResult.genMs}ms / verify {lastZkResult.verifyMs}ms · Nullifier N: {shortenHash(lastZkResult.nullifierHex, 14, 10)}
              </div>
            )}
          </div>
        </div>

        {/* Sybil Split Attack Simulator */}
        <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 space-y-4">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div>
              <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                Sybil Split-Wallet Attack Defense
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                Compare naive quadratic voting (vulnerable to splitting) vs Vektor nullifier-shielded QV.
              </p>
            </div>
            <div className="flex items-center gap-1 p-1 bg-slate-100 dark:bg-slate-800 rounded-lg">
              {([5, 10] as const).map((cnt) => (
                <button
                  key={cnt}
                  type="button"
                  onClick={() => setSimWallets(cnt)}
                  className={`px-2.5 py-1 text-xs font-medium rounded-md cursor-pointer ${
                    simWallets === cnt
                      ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-xs'
                      : 'text-slate-600 dark:text-slate-400'
                  }`}
                >
                  {cnt} wallets
                </button>
              ))}
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-3 text-xs">
            <label htmlFor="sim-stake" className="text-slate-600 dark:text-slate-400">
              Attacker Stake (VKT)
            </label>
            <input
              id="sim-stake"
              type="number"
              min={100}
              max={1000000}
              step={1000}
              value={simStake}
              onChange={(e) => setSimStake(Math.max(100, Number(e.target.value) || 10000))}
              className="w-28 px-2.5 py-1 font-mono bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded-md text-slate-900 dark:text-slate-100"
            />
            <button
              type="button"
              disabled={busy}
              onClick={handleSimulateSybil}
              className="px-3 py-1.5 font-medium bg-slate-900 dark:bg-blue-700 hover:bg-slate-800 dark:hover:bg-blue-800 text-white rounded-lg cursor-pointer disabled:opacity-50"
            >
              Run Split Attack
            </button>
          </div>

          {sim ? (
            <div className="space-y-3 pt-1">
              <div className="space-y-1.5">
                <div className="flex justify-between text-xs font-mono tabular-nums">
                  <span className="text-red-700 dark:text-red-400">
                    Naive QV (unshielded · {sim.amplificationRatio}× exploit)
                  </span>
                  <span className="text-red-700 dark:text-red-400 font-semibold">
                    {sim.naiveVotingPower} VP
                  </span>
                </div>
                <div className="h-2.5 w-full rounded-full bg-slate-100 dark:bg-slate-800 overflow-hidden">
                  <div className="h-full bg-red-600" style={{ width: '100%' }} />
                </div>
              </div>
              <div className="space-y-1.5">
                <div className="flex justify-between text-xs font-mono tabular-nums">
                  <span className="text-emerald-700 dark:text-emerald-400">
                    Vektor Shielded QV ({sim.walletsBlocked} wallets blocked)
                  </span>
                  <span className="text-emerald-700 dark:text-emerald-400 font-semibold">
                    {sim.shieldedVotingPower} VP
                  </span>
                </div>
                <div className="h-2.5 w-full rounded-full bg-slate-100 dark:bg-slate-800 overflow-hidden">
                  <div
                    className="h-full bg-emerald-600"
                    style={{
                      width: `${Math.min(100, (sim.shieldedVotingPower / Math.max(1, sim.naiveVotingPower)) * 100)}%`,
                    }}
                  />
                </div>
              </div>
              <div className="text-xs text-slate-600 dark:text-slate-400 font-mono tabular-nums">
                Blocked {sim.amplificationPreventedPct}% illegitimate amplification across{' '}
                {sim.walletCount} spoofed Gmail dot/plus aliases.
              </div>
            </div>
          ) : (
            <div className="text-xs text-slate-500 dark:text-slate-400 border border-dashed border-slate-200 dark:border-slate-700 rounded-lg p-4">
              Run a split attack to test real alias normalization, shared device-key detection, and nullifier collapsing on {simStake.toLocaleString()} VKT.
            </div>
          )}
        </div>
      </div>

      {/* Live Shielded Quadratic Ballot */}
      {activeProposal && (
        <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 space-y-4">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div className="max-w-2xl">
              <div className="text-xs font-mono text-slate-500 dark:text-slate-400">
                {activeProposal.id} · Nullifier-Enforced Quadratic Ballot
              </div>
              <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100 mt-0.5">
                {activeProposal.title}
              </h2>
              <p className="text-xs text-slate-600 dark:text-slate-400 mt-1">
                {activeProposal.summary}
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                disabled={busy}
                onClick={() => handleCastShieldedVote(activeProposal.id, 'for')}
                className="px-3 py-1.5 text-xs font-medium bg-emerald-700 hover:bg-emerald-800 text-white rounded-lg cursor-pointer disabled:opacity-50"
              >
                Shielded Vote For
              </button>
              <button
                type="button"
                disabled={busy}
                onClick={() => handleCastShieldedVote(activeProposal.id, 'against')}
                className="px-3 py-1.5 text-xs font-medium border border-slate-300 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 text-slate-800 dark:text-slate-200 rounded-lg cursor-pointer disabled:opacity-50"
              >
                Against
              </button>
            </div>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-2 text-xs font-mono tabular-nums text-slate-600 dark:text-slate-400 border-t border-slate-200 dark:border-slate-800 pt-3">
            <span>
              Shielded For: <strong className="text-slate-900 dark:text-slate-100">{activeProposal.forShieldedVp} VP</strong> · Against:{' '}
              <strong className="text-slate-900 dark:text-slate-100">{activeProposal.againstShieldedVp} VP</strong>
            </span>
            <span>
              {activeProposal.uniqueVoters} unique verified voters · {activeProposal.sybilWalletsBlocked} Sybil wallets blocked
            </span>
          </div>
        </div>
      )}

      {/* Sybil Simulation Per-Wallet Trace (if run) */}
      {sim && (
        <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
          <div className="px-5 py-3.5 border-b border-slate-200 dark:border-slate-800">
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Latest Sybil Attack Trace ({sim.walletCount} Wallets)
            </h2>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400 bg-slate-50/70 dark:bg-slate-800/40">
                  <th className="py-2.5 px-5">Spoofed Handle</th>
                  <th className="py-2.5 px-3">Canonical</th>
                  <th className="py-2.5 px-3 text-right">Naive VP</th>
                  <th className="py-2.5 px-3 text-right">Shielded VP</th>
                  <th className="py-2.5 px-5">Defense Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800 font-mono">
                {sim.wallets.map((w) => (
                  <tr key={w.walletAddress}>
                    <td className="py-2.5 px-5 text-slate-800 dark:text-slate-200 whitespace-nowrap">
                      {w.spoofedHandle}
                    </td>
                    <td className="py-2.5 px-3 text-slate-500 dark:text-slate-400 whitespace-nowrap">
                      {w.normalizedHandle}
                    </td>
                    <td className="py-2.5 px-3 text-right tabular-nums text-red-700 dark:text-red-400 whitespace-nowrap">
                      {w.naiveVp}
                    </td>
                    <td className="py-2.5 px-3 text-right tabular-nums text-emerald-700 dark:text-emerald-400 font-semibold whitespace-nowrap">
                      {w.shieldedVp}
                    </td>
                    <td className="py-2.5 px-5 font-sans text-slate-600 dark:text-slate-400">
                      {w.outcome === 'collapsed_single_human' ? 'Anchored once (√sum)' : 'Blocked duplicate nullifier'}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Verified Identity Registry & Web-of-Trust Vouching */}
      <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-200 dark:border-slate-800 flex items-center gap-2">
          <Users className="w-4 h-4 text-slate-600 dark:text-slate-400" />
          <div>
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
              Verified Identity Registry &amp; Web-of-Trust Vouching
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              Each credential holds a unique salted HMAC nullifier and server-side Ed25519 issuer signature. Slashing penalizes sponsoring vouchers (-15 trust).
            </p>
          </div>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-sm">
            <thead>
              <tr className="border-b border-slate-200 dark:border-slate-800 text-xs font-medium text-slate-500 dark:text-slate-400 bg-slate-50/70 dark:bg-slate-800/40">
                <th className="py-3 px-5">Identity / Wallet</th>
                <th className="py-3 px-3">Device / Nullifier</th>
                <th className="py-3 px-3 text-right">Score / Bond</th>
                <th className="py-3 px-3">Tier / Status</th>
                <th className="py-3 px-5 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
              {snapshot.credentials.map((cred) => {
                const isExpanded = expandedCredId === cred.credentialId;
                return (
                  <React.Fragment key={cred.credentialId}>
                    <tr className="hover:bg-slate-50/60 dark:hover:bg-slate-800/40">
                      <td className="py-3 px-5">
                        <div className="font-medium text-slate-900 dark:text-slate-100 whitespace-nowrap">
                          {cred.displayAlias}
                        </div>
                        <div className="font-mono text-xs text-slate-500 dark:text-slate-400 whitespace-nowrap">
                          {shortenHash(cred.primaryAddress, 10, 6)} · {cred.vouchers.length} vouch
                          {cred.vouchers.length === 1 ? '' : 'es'}
                        </div>
                      </td>
                      <td className="py-3 px-3 font-mono text-xs text-slate-600 dark:text-slate-400 whitespace-nowrap">
                        <div>dev: {shortenHash(cred.deviceKeyFingerprint, 8, 4)}</div>
                        <div>nul: {shortenHash(cred.identityNullifierHash, 8, 4)}</div>
                      </td>
                      <td className="py-3 px-3 font-mono tabular-nums text-xs text-right whitespace-nowrap">
                        <div className="text-slate-900 dark:text-slate-100 font-medium">
                          {cred.trustScore}/100
                        </div>
                        <div className="text-slate-500 dark:text-slate-400">
                          {cred.status === 'slashed'
                            ? `-${cred.slashedBondVkt} slashed`
                            : `${cred.bondVkt} VKT bond`}
                        </div>
                      </td>
                      <td
                        className={`py-3 px-3 text-xs font-medium whitespace-nowrap ${
                          cred.status === 'slashed'
                            ? 'text-red-700 dark:text-red-400'
                            : TIER_COLOR[cred.tier]
                        }`}
                      >
                        {cred.status === 'slashed' ? 'Slashed' : TIER_LABEL[cred.tier]}
                      </td>
                      <td className="py-3 px-5 text-right whitespace-nowrap">
                        <div className="inline-flex items-center gap-1.5">
                          {cred.status === 'active' && (
                            <>
                              <button
                                type="button"
                                disabled={busy}
                                onClick={() => handleVouch(cred.credentialId, cred.displayAlias)}
                                className="px-2.5 py-1 text-xs font-medium border border-slate-300 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 rounded text-slate-700 dark:text-slate-300 cursor-pointer"
                              >
                                Vouch
                              </button>
                              <button
                                type="button"
                                disabled={busy}
                                onClick={() =>
                                  handleSlashCredential(cred.credentialId, cred.displayAlias)
                                }
                                className="px-2.5 py-1 text-xs font-medium border border-red-300 dark:border-red-900 text-red-700 dark:text-red-400 hover:bg-red-50 dark:hover:bg-red-950/40 rounded cursor-pointer"
                              >
                                Slash
                              </button>
                            </>
                          )}
                          <button
                            type="button"
                            onClick={() =>
                              setExpandedCredId(isExpanded ? null : cred.credentialId)
                            }
                            className="px-2 py-1 text-xs font-medium text-blue-700 dark:text-blue-400 hover:underline cursor-pointer"
                          >
                            {isExpanded ? 'Hide Sig' : 'View Sig'}
                          </button>
                        </div>
                      </td>
                    </tr>
                    {isExpanded && (
                      <tr className="bg-slate-50/70 dark:bg-slate-800/30">
                        <td colSpan={5} className="px-5 py-3 font-mono text-xs space-y-1">
                          <div className="text-slate-700 dark:text-slate-300 break-all">
                            <strong>Ed25519 Issuer Sig:</strong> {cred.issuerSignatureHex}
                          </div>
                          <div className="text-slate-500 dark:text-slate-400 break-all">
                            <strong>Issuer PubKey:</strong> {cred.issuerPublicKeyHex}
                          </div>
                          <div className="text-slate-500 dark:text-slate-400">
                            <strong>Device Binding:</strong> {cred.deviceBindingType} ·{' '}
                            <strong>Linked Wallets:</strong> {cred.linkedAddresses.length}
                          </div>
                        </td>
                      </tr>
                    )}
                  </React.Fragment>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>

      {/* Audit Log */}
      <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
        <div className="px-5 py-3.5 border-b border-slate-200 dark:border-slate-800">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            Sybil Defense Audit Log
          </h2>
        </div>
        <div className="divide-y divide-slate-200 dark:divide-slate-800 max-h-72 overflow-y-auto">
          {snapshot.recentEvents.map((evt) => {
            const accent =
              evt.kind === 'duplicate_blocked' || evt.kind === 'sybil_slashed'
                ? 'text-red-700 dark:text-red-400'
                : evt.kind === 'sybil_attack_simulated'
                ? 'text-amber-700 dark:text-amber-400'
                : 'text-blue-700 dark:text-blue-400';
            return (
              <div key={evt.id} className="px-5 py-3 text-xs space-y-0.5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className={`font-semibold uppercase tracking-wide ${accent}`}>
                    {evt.kind.replace(/_/g, ' ')}
                  </span>
                  <span className="font-mono text-slate-500 dark:text-slate-400">
                    {new Date(evt.timestamp).toLocaleTimeString()}
                  </span>
                </div>
                <div className="font-medium text-slate-900 dark:text-slate-100">{evt.summary}</div>
                <div className="text-slate-600 dark:text-slate-400">{evt.detail}</div>
              </div>
            );
          })}
        </div>
      </div>
    </div>
  );
};
