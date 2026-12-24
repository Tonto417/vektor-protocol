import { getOrCreateSessionDeviceKey, signDeviceChallenge } from './deviceKey';
import type {
  LedgerProtocolParams,
  MempoolTxEnvelope,
  SignedTxPayload,
  TxPayloadData,
  UnifiedLedgerSnapshot,
} from '../../server/ledgerTypes';
import type { ClusterSnapshot } from '../../server/types';

function canonicalStringifyClient(value: unknown): string {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((v) => canonicalStringifyClient(v)).join(',')}]`;
  }
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj)
    .filter((k) => obj[k] !== undefined)
    .sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalStringifyClient(obj[k])}`).join(',')}}`;
}

export function canonicalTxSigningMessageClient(payload: SignedTxPayload): string {
  return `VEKTOR:TX:v1:${canonicalStringifyClient(payload)}`;
}

export interface SubmitSignedTxResult {
  ok: boolean;
  code?: string;
  error?: string;
  status?: 'finalized' | 'pending_mempool';
  blockHeight?: number | null;
  tx?: MempoolTxEnvelope;
  ledgerSnapshot?: UnifiedLedgerSnapshot;
  clusterSnapshot?: ClusterSnapshot;
}

/**
 * Signs a canonical Vektor ledger transaction with the browser's non-extractable
 * ECDSA P-256 WebCrypto device key and submits it to the 6-node Ed25519 BFT mempool.
 */
export async function signAndSubmitLedgerTx(input: {
  kind: SignedTxPayload['kind'];
  fromAddress: string;
  data: TxPayloadData;
  feeVkt?: number;
  fastFinalize?: boolean;
  keySlotId?: string;
}): Promise<SubmitSignedTxResult> {
  try {
    // Pull exact expected sequential nonce and base fee floor from authoritative server ledger
    const stateRes = await fetch('/api/ledger/state');
    if (!stateRes.ok) {
      return { ok: false, error: 'Could not reach authoritative BFT ledger.' };
    }
    const snap = (await stateRes.json()) as UnifiedLedgerSnapshot;
    const acc = snap.accounts[input.fromAddress];
    if (!acc) {
      return {
        ok: false,
        error: `Account ${input.fromAddress.slice(0, 12)}… is not registered on the authoritative ledger.`,
      };
    }

    const queuedForAddr = snap.mempool.filter((m) => m.payload.fromAddress === input.fromAddress).length;
    const nonce = acc.nonce + queuedForAddr;
    const params: LedgerProtocolParams = snap.params;
    const feeVkt = Math.max(params.baseFeeVkt, Number(input.feeVkt ?? params.baseFeeVkt));

    const payload: SignedTxPayload = {
      kind: input.kind,
      fromAddress: input.fromAddress,
      nonce,
      feeVkt,
      timestamp: Date.now(),
      data: input.data,
    };

    // Sign canonical UTF-8 payload using non-extractable browser ECDSA P-256 WebCrypto key
    const keyHandle = await getOrCreateSessionDeviceKey(input.keySlotId ?? 'primary-session-key');
    const signingMsg = canonicalTxSigningMessageClient(payload);
    const signatureHex = await signDeviceChallenge(keyHandle, signingMsg);

    const submitRes = await fetch('/api/ledger/tx', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        payload,
        signerPublicKeyHex: keyHandle.publicKeyHex,
        signatureHex,
        fastFinalize: input.fastFinalize !== false,
      }),
    });

    const data = (await submitRes.json()) as SubmitSignedTxResult;
    if (!submitRes.ok || !data.ok) {
      return {
        ok: false,
        code: data.code,
        error: data.error ?? 'Transaction rejected by BFT mempool.',
      };
    }
    return data;
  } catch {
    return {
      ok: false,
      error: 'WebCrypto transaction signing or network submission failed.',
    };
  }
}
