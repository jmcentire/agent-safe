/**
 * Token minting and verification for Agent-Safe capability tokens.
 * Uses Ed25519 for signing via node:crypto (zero deps).
 */

import { createPrivateKey, createPublicKey, sign, generateKeyPairSync } from 'node:crypto';
import { parseSExpr, evalPolicy } from './spl.js';
import { verifyEd25519, sha256 } from './crypto.js';

export interface Token {
  version: string;
  policy: string;
  merkle_root?: string;
  hash_chain_commitment?: string;
  sealed: boolean;
  expires?: string;
  public_key: string;
  signature: string;
  pop_key?: string | null;
}

export interface MintOptions {
  merkleRoot?: string;
  hashChainCommitment?: string;
  sealed?: boolean;
  expires?: string;
  popKey?: string;
}

export interface VerifyTokenOptions {
  vars?: Record<string, any>;
  per_day_count?: (action: string, day: string) => number;
  crypto?: {
    dpop_ok?: () => boolean;
    merkle_ok?: (tuple: any[]) => boolean;
    vrf_ok?: (day: string, amount: number) => boolean;
    thresh_ok?: () => boolean;
  };
  now?: string;
  trustedKeys: string[];
  challenge?: string;
  allowLegacyBearer?: boolean;
  presentationSignature?: string;
}

/**
 * Generate an Ed25519 keypair.
 * @returns { publicKey: hex, privateKey: hex }
 */
export function generateKeypair(): { publicKey: string; privateKey: string } {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const pubRaw = publicKey.export({ type: 'spki', format: 'der' }).subarray(12); // strip DER prefix
  const privRaw = privateKey.export({ type: 'pkcs8', format: 'der' }).subarray(16); // strip DER prefix
  return {
    publicKey: Buffer.from(pubRaw).toString('hex'),
    privateKey: Buffer.from(privRaw).toString('hex'),
  };
}

function validHex(value: unknown, length: number): value is string {
  return typeof value === 'string' && value.length === length && /^[a-fA-F0-9]+$/.test(value);
}

function validText(value: unknown): value is string {
  return typeof value === 'string' && !/[\uD800-\uDFFF]/u.test(value);
}

function legacyPayload(policy: string, merkleRoot?: string, hashChainCommitment?: string,
                       sealed = false, expires?: string): string {
  const fields = [policy, merkleRoot ?? '', hashChainCommitment ?? '', sealed ? '1' : '0', expires ?? ''];
  if (typeof sealed !== 'boolean' || fields.some(f => !validText(f) || f.includes('\0'))) {
    throw new Error('invalid signature');
  }
  fields[0] = policy.trim();
  return fields.join('\0');
}

export function signingPayload(policy: string, merkleRoot?: string, hashChainCommitment?: string,
                               sealed?: boolean, expires?: string, popKey?: string | null): Buffer {
  if (popKey != null && popKey !== '' && !validHex(popKey, 64)) throw new Error('invalid signature');
  const body = legacyPayload(policy, merkleRoot, hashChainCommitment, sealed, expires);
  return Buffer.from(['agent-safe-token', '0.3.0', body, popKey ?? ''].join('\0'));
}

function quote(text: string): string {
  if (!validText(text)) throw new Error('request cannot be canonicalized');
  return '"' + text.replace(/["\\\x00-\x1f]/g, ch =>
    ch === '"' || ch === '\\' ? '\\' + ch : '\\u' + ch.charCodeAt(0).toString(16).padStart(4, '0')
  ) + '"';
}

function canonical(value: unknown): string {
  if (value === null || typeof value === 'boolean' || Number.isSafeInteger(value)) return String(value);
  if (typeof value === 'string') return quote(value);
  if (Array.isArray(value)) return '[' + Array.from(value, canonical).join(',') + ']';
  if (typeof value === 'object' && [Object.prototype, null].includes(Object.getPrototypeOf(value))
      && !Object.getOwnPropertySymbols(value).length) {
    const obj = value as Record<string, unknown>;
    const keys = Object.keys(obj).sort((a, b) => Buffer.compare(Buffer.from(a), Buffer.from(b)));
    return '{' + keys.map(k => quote(k) + ':' + canonical(obj[k])).join(',') + '}';
  }
  throw new Error('request cannot be canonicalized');
}

export function canonicalRequest(req: Record<string, unknown>): Uint8Array {
  if (!req || typeof req !== 'object' || Array.isArray(req)) throw new Error('request cannot be canonicalized');
  return Buffer.from(canonical(req));
}

function validChallenge(challenge: unknown): challenge is string {
  return validText(challenge) && challenge.length > 0 && !challenge.includes('\0');
}

function proof(payload: Buffer, req: Record<string, unknown>, challenge: string): Uint8Array {
  const digest = (bytes: Uint8Array) => Buffer.from(sha256(bytes)).toString('hex');
  return sha256(['agent-safe-pop', '0.3.0', digest(payload), digest(canonicalRequest(req)), challenge].join('\0'));
}

function privateKey(seed: string) {
  if (!validHex(seed, 64)) throw new Error('invalid private key');
  const key = Buffer.from('302e020100300506032b657004220420' + seed, 'hex');
  return createPrivateKey({ key, format: 'der', type: 'pkcs8' });
}

export function createPresentationSignature(token: Token, agentPrivateKeyHex: string,
                                            req: Record<string, unknown>, challenge: string): string {
  if (!validChallenge(challenge)) throw new Error('PoP binding requires challenge');
  const payload = signingPayload(token.policy, token.merkle_root, token.hash_chain_commitment,
                                 token.sealed, token.expires, token.pop_key);
  return sign(null, proof(payload, req, challenge), privateKey(agentPrivateKeyHex)).toString('hex');
}

/**
 * Mint a signed capability token.
 * @param policy - SPL policy source string
 * @param privateKeyHex - Hex-encoded Ed25519 private key (32 bytes seed)
 * @param options - Optional token metadata
 * @returns Signed token object
 */
export function mint(policy: string, privateKeyHex: string, options: MintOptions = {}): Token {
  const sealedVal = options.sealed ?? false;
  const payload = signingPayload(
    policy, options.merkleRoot, options.hashChainCommitment, sealedVal, options.expires, options.popKey,
  );

  const keyObj = privateKey(privateKeyHex);
  const signature = sign(null, payload, keyObj);

  // Derive public key
  const pubKey = createPublicKey(keyObj);
  const pubDer = pubKey.export({ type: 'spki', format: 'der' });
  const pubRaw = pubDer.subarray(12);

  const token: Token = {
    version: '0.3.0',
    policy: policy.trim(),
    merkle_root: options.merkleRoot,
    hash_chain_commitment: options.hashChainCommitment,
    sealed: sealedVal,
    expires: options.expires,
    public_key: Buffer.from(pubRaw).toString('hex'),
    signature: Buffer.from(signature).toString('hex'),
  };
  if (options.popKey) token.pop_key = options.popKey;
  return token;
}

/**
 * Verify a token and evaluate its policy against a request.
 * @param token - Token object or JSON string
 * @param req - Request object
 * @param options - Verification options (vars, crypto callbacks, etc.)
 * @returns The policy decision, sealing state and any refusal reason.
 */
export function verifyToken(
  token: Token | string,
  req: Record<string, any>,
  options: VerifyTokenOptions,
): { allow: boolean; sealed: boolean; error?: string } {
  let sealed = false;
  const refuse = (error: string) => ({ allow: false, sealed, error });
  if (!Array.isArray(options?.trustedKeys) || !options.trustedKeys.length) return refuse('no trusted keys');

  let t: Token;
  try {
    t = typeof token === 'string' ? JSON.parse(token) : token;
  } catch {
    return refuse('unsupported token version');
  }
  sealed = t?.sealed === true;
  const legacy = t?.version === '0.2.0';
  if (!legacy && t?.version !== '0.3.0') return refuse('unsupported token version');
  if (legacy) {
    if (typeof t.pop_key === 'string' && t.pop_key.length) return refuse('legacy token names a holder');
    if (options.allowLegacyBearer !== true) return refuse('legacy token refused');
  }

  const issuer = options.trustedKeys.find(k => validHex(k, 64) && validHex(t.public_key, 64)
    && k.toLowerCase() === t.public_key.toLowerCase());
  if (!issuer) return refuse('untrusted issuer key');

  let payload: Buffer;
  if (t.pop_key != null && typeof t.pop_key !== 'string') return refuse('invalid signature');
  try {
    const fields = [t.policy, t.merkle_root, t.hash_chain_commitment, t.sealed, t.expires] as const;
    payload = legacy ? Buffer.from(legacyPayload(...fields)) : signingPayload(...fields, t.pop_key);
  } catch {
    return refuse('invalid signature');
  }
  if (!validHex(t.signature, 128) || !verifyEd25519(payload, t.signature, issuer)) {
    return refuse('invalid signature');
  }

  // Check expiration
  if (t.expires && new Date(t.expires) < new Date(options.now ?? new Date().toISOString())) {
    return { allow: false, sealed, error: 'token expired' };
  }

  if (t.pop_key) {
    if (!options.presentationSignature) return refuse('PoP binding requires presentation signature');
    if (!validChallenge(options.challenge)) return refuse('PoP binding requires challenge');
    let digest: Uint8Array;
    try {
      digest = proof(payload, req, options.challenge);
    } catch {
      return refuse('request cannot be canonicalized');
    }
    if (!validHex(options.presentationSignature, 128)
        || !verifyEd25519(digest, options.presentationSignature, t.pop_key)) {
      return refuse('invalid presentation signature');
    }
  }

  // Parse and evaluate
  const ast = parseSExpr(t.policy);
  const ctx = {
    req,
    vars: options.vars ?? {},
    now: options.now ?? new Date().toISOString(),
    per_day_count: options.per_day_count ?? (() => 0),
    crypto: {
      dpop_ok: options.crypto?.dpop_ok ?? (() => false),
      merkle_ok: options.crypto?.merkle_ok ?? (() => false),
      vrf_ok: options.crypto?.vrf_ok ?? (() => false),
      thresh_ok: options.crypto?.thresh_ok ?? (() => false),
    },
  };
  const allow = !!evalPolicy(ast, ctx);

  return { allow, sealed };
}
