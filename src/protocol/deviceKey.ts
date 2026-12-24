export interface BrowserDeviceKeyHandle {
  publicKeyHex: string;
  keyPair: CryptoKeyPair;
  bindingType: 'ecdsa_p256_webcrypto';
}

function bytesToHex(buffer: ArrayBuffer): string {
  const bytes = new Uint8Array(buffer);
  let hex = '';
  for (let i = 0; i < bytes.length; i += 1) {
    hex += bytes[i].toString(16).padStart(2, '0');
  }
  return hex;
}

const cachedBySession = new Map<string, BrowserDeviceKeyHandle>();

/**
 * Generates (or reuses within the active browser tab session) a real non-extractable
 * ECDSA P-256 keypair inside WebCrypto. Because `extractable` is false, the private
 * key can never be read out of the browser cryptographic subsystem.
 */
export async function getOrCreateSessionDeviceKey(
  slotId = 'default-device'
): Promise<BrowserDeviceKeyHandle> {
  const existing = cachedBySession.get(slotId);
  if (existing) return existing;

  const keyPair = await window.crypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' },
    false,
    ['sign', 'verify']
  );
  const spki = await window.crypto.subtle.exportKey('spki', keyPair.publicKey);
  const handle: BrowserDeviceKeyHandle = {
    publicKeyHex: bytesToHex(spki),
    keyPair,
    bindingType: 'ecdsa_p256_webcrypto',
  };
  cachedBySession.set(slotId, handle);
  return handle;
}

/**
 * Signs a UTF-8 challenge string with the non-extractable ECDSA P-256 private key.
 * Output is IEEE P1363 raw 64-byte hex matching Node.js `dsaEncoding: 'ieee-p1363'`.
 */
export async function signDeviceChallenge(
  handle: BrowserDeviceKeyHandle,
  challengeMessage: string
): Promise<string> {
  const encoded = new TextEncoder().encode(challengeMessage);
  const sig = await window.crypto.subtle.sign(
    { name: 'ECDSA', hash: { name: 'SHA-256' } },
    handle.keyPair.privateKey,
    encoded
  );
  return bytesToHex(sig);
}

/**
 * Checks honestly whether hardware Passkey / WebAuthn platform authenticators are
 * available in the current execution context (iframes frequently restrict this API).
 */
export function probeWebAuthnSupport(): 'available' | 'restricted' {
  if (typeof window === 'undefined' || !('PublicKeyCredential' in window)) {
    return 'restricted';
  }
  try {
    const inCrossOriginIframe = window.self !== window.top;
    return inCrossOriginIframe ? 'restricted' : 'available';
  } catch {
    return 'restricted';
  }
}
