// Token format 0.3.0 (holder binding), tested against the shared vectors.
//
// Every expected value comes from examples/crypto/holder_binding_vectors.json,
// which is generated from the public contract independently of this SDK, or is
// stated directly by the contract. Nothing here is recorded from SDK output.

import { describe, it } from 'node:test';
import * as assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { parseSExpr } from './spl.js';
import {
  canonicalRequest,
  createPresentationSignature,
  mint,
  signingPayload,
  verifyToken,
} from './token.js';

const vectors: any = JSON.parse(
  readFileSync(
    resolve(import.meta.dirname!, '../../../examples/crypto/holder_binding_vectors.json'),
    'utf8',
  ),
);
const keys = vectors.keys;

const POLICY = '(and (= (get req "action") "payments.create") (<= (get req "amount") 5000))';
const NOW = '2026-06-15T12:00:00Z';

function hex(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString('hex');
}

function orUndefined<T>(v: T | null): T | undefined {
  return v === null ? undefined : v;
}

function verifyCase(c: any, requestOverride?: Record<string, any>) {
  return verifyToken(c.token, requestOverride ?? JSON.parse(c.request_json), {
    // null in the vector file means the caller supplied no list at all.
    trustedKeys: orUndefined(c.trusted_keys) as string[],
    presentationSignature: orUndefined(c.presentation_signature),
    challenge: orUndefined(c.challenge),
    allowLegacyBearer: c.allow_legacy_bearer,
    now: c.now,
  });
}

function findCase(name: string): any {
  const c = vectors.verification_cases.find((x: any) => x.name === name);
  assert.ok(c, `vector case ${name} not found`);
  return c;
}

describe('holder binding: signed text (contract section 2)', () => {
  for (const c of vectors.signed_text_cases) {
    it(`${c.name}: ${c.claim}`, () => {
      const got = signingPayload(
        c.policy,
        orUndefined(c.merkle_root),
        orUndefined(c.hash_chain_commitment),
        c.sealed,
        orUndefined(c.expires),
        orUndefined(c.pop_key),
      );
      assert.equal(hex(got), c.expected_hex);
    });
  }
});

describe('holder binding: canonical request bytes (contract section 5)', () => {
  for (const c of vectors.canonical_request_cases) {
    it(`${c.name}: ${c.claim}`, () => {
      assert.equal(hex(canonicalRequest(JSON.parse(c.request_json))), c.expected_hex);
    });
  }

  for (const c of vectors.canonical_request_rejections) {
    it(`rejects ${c.name}: ${c.claim}`, () => {
      const req = JSON.parse(c.request_json);
      assert.throws(() => canonicalRequest(req), Error);
    });
  }

  it('rejects NaN', () => {
    assert.throws(() => canonicalRequest({ amount: NaN }), Error);
  });

  it('rejects positive infinity', () => {
    assert.throws(() => canonicalRequest({ amount: Infinity }), Error);
  });

  it('rejects negative infinity', () => {
    assert.throws(() => canonicalRequest({ amount: -Infinity }), Error);
  });

  it('rejects a lone surrogate in a value', () => {
    assert.throws(() => canonicalRequest({ payee: 'Tallis \ud800 Freight' }), Error);
  });

  it('rejects a lone surrogate in a key', () => {
    assert.throws(() => canonicalRequest({ ['pay\udc00ee']: 'Tallis Freight' }), Error);
  });

  it('rejects an SPL symbol', () => {
    const req = { payee: parseSExpr('tallis') };
    assert.throws(() => canonicalRequest(req), Error);
  });

  it('rejects an SPL symbol at depth', () => {
    const req = { items: [1, { payee: parseSExpr('tallis') }] };
    assert.throws(() => canonicalRequest(req), Error);
  });

  it('writes negative zero as 0', () => {
    assert.equal(Buffer.from(canonicalRequest({ n: -0 })).toString('utf8'), '{"n":0}');
  });
});

describe('holder binding: presentation signature (contract section 6)', () => {
  for (const c of vectors.proof_cases) {
    it(`${c.name}: ${c.claim}`, () => {
      const got = createPresentationSignature(
        c.token,
        c.holder_seed_hex,
        JSON.parse(c.request_json),
        c.challenge,
      );
      assert.equal(got, c.expected_presentation_signature);
    });
  }

  it('creating a proof fails when the request cannot be canonicalized', () => {
    const c = vectors.proof_cases[0];
    const req = { ...JSON.parse(c.request_json), amount: 12.5 };
    assert.throws(
      () => createPresentationSignature(c.token, c.holder_seed_hex, req, c.challenge),
      Error,
    );
  });
});

describe('holder binding: mint, prove, verify', () => {
  for (const c of vectors.proof_cases) {
    it(`round trip ${c.name}`, () => {
      const req = JSON.parse(c.request_json);
      const token = mint(c.token.policy, c.issuer_seed_hex, { popKey: c.token.pop_key });
      assert.equal(token.version, '0.3.0');
      assert.equal(token.pop_key, c.token.pop_key);
      // Ed25519 is deterministic, so the issuer signature is fixed by the contract.
      assert.equal(token.signature, c.token.signature);
      const proof = createPresentationSignature(token, c.holder_seed_hex, req, c.challenge);
      assert.equal(proof, c.expected_presentation_signature);
      const result = verifyToken(token, req, {
        trustedKeys: [c.token.public_key],
        presentationSignature: proof,
        challenge: c.challenge,
        now: NOW,
      });
      assert.equal(result.allow, true);
      assert.equal(result.error, undefined);
    });
  }

  it('a minted bearer token is version 0.3.0 and verifies', () => {
    const issuer = keys.issuer_primary;
    const token = mint(POLICY, issuer.seed_hex);
    assert.equal(token.version, '0.3.0');
    assert.equal(token.pop_key, undefined);
    const result = verifyToken(token, { action: 'payments.create', amount: 1250 }, {
      trustedKeys: [issuer.public_key_hex],
      now: NOW,
    });
    assert.equal(result.allow, true);
  });

  it('a minted token is refused by a verifier trusting another issuer', () => {
    const token = mint(POLICY, keys.issuer_untrusted.seed_hex);
    const result = verifyToken(token, { action: 'payments.create', amount: 1250 }, {
      trustedKeys: [keys.issuer_primary.public_key_hex],
      now: NOW,
    });
    assert.equal(result.allow, false);
    assert.equal(result.error, 'untrusted issuer key');
  });

  it('mint fails when the policy contains NUL', () => {
    const policy = POLICY + '\0(or)';
    const seed = keys.issuer_primary.seed_hex;
    assert.throws(() => mint(policy, seed), Error);
  });

  it('mint fails when popKey contains NUL', () => {
    const seed = keys.issuer_primary.seed_hex;
    const options = { popKey: keys.holder.public_key_hex.slice(0, -1) + '\0' };
    assert.throws(() => mint(POLICY, seed, options), Error);
  });

  it('mint fails when expires contains NUL', () => {
    const seed = keys.issuer_primary.seed_hex;
    const options = { expires: '2099-01-01T00:00:00Z\0' };
    assert.throws(() => mint(POLICY, seed, options), Error);
  });

  it('mint fails when merkleRoot contains NUL', () => {
    const seed = keys.issuer_primary.seed_hex;
    const options = { merkleRoot: 'ab\0cd' };
    assert.throws(() => mint(POLICY, seed, options), Error);
  });
});

describe('holder binding: token verification (contract sections 1, 3, 4, 6, 7)', () => {
  for (const c of vectors.verification_cases) {
    it(`[${c.group}] ${c.name}: ${c.claim}`, () => {
      const result = verifyCase(c);
      assert.equal(result.allow, c.expected.allow);
      // A policy denial carries no error; a refusal carries exactly the contract string.
      assert.equal(result.error ?? null, c.expected.error);
    });
  }

  it('options without a trustedKeys member refuse with no trusted keys', () => {
    // A JavaScript caller is not held to the type; it must still be refused.
    const c = findCase('bearer_valid');
    const result = verifyToken(c.token, JSON.parse(c.request_json), { now: c.now } as any);
    assert.equal(result.allow, false);
    assert.equal(result.error, 'no trusted keys');
  });

  it('a holder-bound token refuses a request containing NaN', () => {
    const c = findCase('holder_valid');
    const result = verifyCase(c, { ...JSON.parse(c.request_json), weight: NaN });
    assert.equal(result.allow, false);
    assert.equal(result.error, 'request cannot be canonicalized');
  });

  it('a holder-bound token refuses a request containing a lone surrogate', () => {
    const c = findCase('holder_valid');
    const result = verifyCase(c, { ...JSON.parse(c.request_json), note: '\udfff' });
    assert.equal(result.allow, false);
    assert.equal(result.error, 'request cannot be canonicalized');
  });
});
