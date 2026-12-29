#!/usr/bin/env node
// Generates examples/crypto/holder_binding_vectors.json: the cross-SDK vectors
// for token format 0.3.0 (holder binding).
//
// Everything here is derived from the public contract text, with this script's
// own code. No SDK is imported or consulted. Plain Node, node:crypto only.
//
//   node examples/crypto/generate_holder_binding_vectors.mjs          write the file
//   node examples/crypto/generate_holder_binding_vectors.mjs --check  fail if the file on disk differs
//
// The script has two halves that share no helper functions:
//   PART 1 builds the vectors (signed text, canonical request bytes, proofs, tokens).
//   PART 2 re-derives every expected value a different way and refuses to write
//          the file unless both halves and the hand-written expectations agree.
//
// Every key is made up: seeds are SHA-256 of a fixed label. The companies
// (Northwind Ledger, Tallis Freight, ...) are fictional.

import { createHash, createPrivateKey, createPublicKey, sign, verify } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const OUT = join(dirname(fileURLToPath(import.meta.url)), 'holder_binding_vectors.json');

// ===========================================================================
// PART 1: build
// ===========================================================================

const PKCS8_ED25519_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex');

function makeKey(label, role) {
  const seed = createHash('sha256')
    .update('agent-safe holder-binding test vector seed: ' + label)
    .digest();
  const priv = createPrivateKey({
    key: Buffer.concat([PKCS8_ED25519_PREFIX, seed]),
    format: 'der',
    type: 'pkcs8',
  });
  const pub = createPublicKey(priv).export({ format: 'der', type: 'spki' }).subarray(-32);
  return { label, role, seed_hex: seed.toString('hex'), public_key_hex: pub.toString('hex'), priv };
}

const KEYS = {
  issuer_primary: makeKey('Northwind Ledger issuer key 1', 'trusted issuer'),
  issuer_secondary: makeKey('Northwind Ledger issuer key 2', 'trusted issuer after rotation'),
  issuer_untrusted: makeKey('Greyfen Clearing issuer key', 'issuer the verifier does not trust'),
  holder: makeKey('Tallis Freight purchasing agent', 'holder named in the token'),
  thief: makeKey('Corvid Relay agent', 'party that stole a token'),
};
const A = KEYS.issuer_primary;
const B = KEYS.issuer_secondary;
const R = KEYS.issuer_untrusted;
const H = KEYS.holder;
const T = KEYS.thief;

const sha256Hex = (buf) => createHash('sha256').update(buf).digest('hex');
const edSign = (key, bytes) => sign(null, bytes, key.priv).toString('hex');

// Contract section 2: eight fields joined by one NUL.
function signedText030(f) {
  const parts = [
    'agent-safe-token',
    '0.3.0',
    f.policy.trim(),
    f.merkle_root ?? '',
    f.hash_chain_commitment ?? '',
    f.sealed ? '1' : '0',
    f.expires ?? '',
    f.pop_key ?? '',
  ];
  return Buffer.from(parts.join('\0'), 'utf8');
}

// Contract section 2, last paragraph: the legacy five-field form.
function signedText020(f) {
  const parts = [
    f.policy.trim(),
    f.merkle_root ?? '',
    f.hash_chain_commitment ?? '',
    f.sealed ? '1' : '0',
    f.expires ?? '',
  ];
  return Buffer.from(parts.join('\0'), 'utf8');
}

// Contract section 5. Works on values parsed by JSON.parse.
const MAX_INT = 9007199254740991;
function canonValue(v) {
  if (v === null) return 'null';
  if (v === true) return 'true';
  if (v === false) return 'false';
  if (typeof v === 'number') {
    if (!Number.isInteger(v) || Math.abs(v) > MAX_INT) throw new Error('number cannot be canonicalized');
    return v === 0 ? '0' : String(v);
  }
  if (typeof v === 'string') return canonString(v);
  if (Array.isArray(v)) return '[' + v.map(canonValue).join(',') + ']';
  if (typeof v === 'object') {
    const keys = Object.keys(v).sort((x, y) => Buffer.compare(Buffer.from(x, 'utf8'), Buffer.from(y, 'utf8')));
    return '{' + keys.map((k) => canonString(k) + ':' + canonValue(v[k])).join(',') + '}';
  }
  throw new Error('value cannot be canonicalized');
}
function canonString(s) {
  let out = '"';
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c >= 0xd800 && c <= 0xdbff) {
      const d = s.charCodeAt(i + 1);
      if (!(d >= 0xdc00 && d <= 0xdfff)) throw new Error('lone surrogate');
      out += s[i] + s[i + 1];
      i++;
    } else if (c >= 0xdc00 && c <= 0xdfff) {
      throw new Error('lone surrogate');
    } else if (c === 0x22) out += '\\"';
    else if (c === 0x5c) out += '\\\\';
    else if (c < 0x20) out += '\\u00' + c.toString(16).padStart(2, '0');
    else out += s[i];
  }
  return out + '"';
}
function canonicalRequest(requestJson) {
  return Buffer.from(canonValue(JSON.parse(requestJson)), 'utf8');
}

// Contract section 6.
function proofText(signedText, canonicalBytes, challenge) {
  return Buffer.from(
    ['agent-safe-pop', '0.3.0', sha256Hex(signedText), sha256Hex(canonicalBytes), challenge].join('\0'),
    'utf8',
  );
}
function presentationSignature(holderKey, token, requestJson, challenge) {
  const text = proofText(signedText030(token), canonicalRequest(requestJson), challenge);
  return edSign(holderKey, createHash('sha256').update(text).digest());
}

// Token objects. Key order is fixed so the output file is stable.
function tokenObject(version, issuer, f, signature) {
  const t = { version, policy: f.policy, sealed: !!f.sealed };
  if (f.expires != null) t.expires = f.expires;
  if (f.merkle_root != null) t.merkle_root = f.merkle_root;
  if (f.hash_chain_commitment != null) t.hash_chain_commitment = f.hash_chain_commitment;
  if (f.pop_key != null) t.pop_key = f.pop_key;
  t.public_key = issuer.public_key_hex;
  t.signature = signature;
  return t;
}
const mint030 = (issuer, f) => tokenObject('0.3.0', issuer, f, edSign(issuer, signedText030(f)));
// A 0.2.0 token: the legacy text is signed. pop_key, if given, was never signed in 0.2.0.
const mint020 = (issuer, f) => tokenObject('0.2.0', issuer, f, edSign(issuer, signedText020(f)));

const without = (obj, key) => {
  const o = { ...obj };
  delete o[key];
  return o;
};
const flipFirstByte = (hex) => (hex.startsWith('00') ? '01' : '00') + hex.slice(2);

// ---------------------------------------------------------------------------
// Fixed inputs
// ---------------------------------------------------------------------------

const POLICY = '(and (= (get req "action") "payments.create") (<= (get req "amount") 5000))';
const POLICY_WIDER = '(and (= (get req "action") "payments.create") (<= (get req "amount") 50000))';
const NOW = '2026-06-15T12:00:00Z';
const CHALLENGE = 'nw-challenge-7f3a9c52e1b04d68';
const CHALLENGE_OTHER = 'nw-challenge-0b91d4aa37c2e5f6';

const REQ = '{"action":"payments.create","amount":1250,"currency":"EUR","payee":"Tallis Freight","reference":"NL-2026-0042"}';
const REQ_AMOUNT_CHANGED = '{"action":"payments.create","amount":1251,"currency":"EUR","payee":"Tallis Freight","reference":"NL-2026-0042"}';
const REQ_OVER_LIMIT = '{"action":"payments.create","amount":9000,"currency":"EUR","payee":"Tallis Freight","reference":"NL-2026-0042"}';
const REQ_FRACTION = '{"action":"payments.create","amount":12.5,"currency":"EUR","payee":"Tallis Freight","reference":"NL-2026-0042"}';

// ---------------------------------------------------------------------------
// Signed-text cases (contract section 2)
// ---------------------------------------------------------------------------

const MERKLE = sha256Hex(Buffer.from('made-up merkle root for Northwind Ledger'));
const CHAIN = sha256Hex(Buffer.from('made-up hash chain commitment for Northwind Ledger'));

const signedTextInputs = [
  {
    name: 'bearer_minimal',
    claim: 'Only a policy: every optional field is empty and sealed_flag is "0".',
    policy: POLICY, merkle_root: null, hash_chain_commitment: null, sealed: false, expires: null, pop_key: null,
  },
  {
    name: 'holder_minimal',
    claim: 'The holder key is the eighth field, so it is covered by the issuer signature.',
    policy: POLICY, merkle_root: null, hash_chain_commitment: null, sealed: false, expires: null, pop_key: H.public_key_hex,
  },
  {
    name: 'bearer_with_expires',
    claim: 'expires is the seventh field.',
    policy: POLICY, merkle_root: null, hash_chain_commitment: null, sealed: false, expires: '2027-01-01T00:00:00Z', pop_key: null,
  },
  {
    name: 'holder_with_expires',
    claim: 'expires and pop_key are both signed.',
    policy: POLICY, merkle_root: null, hash_chain_commitment: null, sealed: false, expires: '2027-01-01T00:00:00Z', pop_key: H.public_key_hex,
  },
  {
    name: 'sealed_only',
    claim: 'sealed true writes "1" in the sixth field.',
    policy: POLICY, merkle_root: null, hash_chain_commitment: null, sealed: true, expires: null, pop_key: null,
  },
  {
    name: 'all_fields_bearer',
    claim: 'All optional fields present, no holder: the text ends with an empty eighth field.',
    policy: POLICY, merkle_root: MERKLE, hash_chain_commitment: CHAIN, sealed: true, expires: '2027-01-01T00:00:00Z', pop_key: null,
  },
  {
    name: 'all_fields_holder',
    claim: 'All eight fields populated, in contract order.',
    policy: POLICY, merkle_root: MERKLE, hash_chain_commitment: CHAIN, sealed: true, expires: '2027-01-01T00:00:00Z', pop_key: H.public_key_hex,
  },
  {
    name: 'merkle_root_only',
    claim: 'merkle_root is the fourth field and is not confused with hash_chain_commitment.',
    policy: POLICY, merkle_root: MERKLE, hash_chain_commitment: null, sealed: false, expires: null, pop_key: null,
  },
  {
    name: 'hash_chain_commitment_only',
    claim: 'hash_chain_commitment is the fifth field and is not confused with merkle_root.',
    policy: POLICY, merkle_root: null, hash_chain_commitment: CHAIN, sealed: false, expires: null, pop_key: null,
  },
  {
    name: 'policy_whitespace_trimmed',
    claim: 'Leading and trailing whitespace of the policy is not signed.',
    policy: ' \n\t' + POLICY + ' \n ', merkle_root: null, hash_chain_commitment: null, sealed: false, expires: null, pop_key: H.public_key_hex,
  },
  {
    name: 'policy_non_ascii',
    claim: 'The text is UTF-8: non-ASCII policy characters are written as their UTF-8 bytes.',
    policy: '(= (get req "payee") "Zoë Müller 株式会社 😀")', merkle_root: null, hash_chain_commitment: null, sealed: false, expires: null, pop_key: H.public_key_hex,
  },
];
const signedTextCases = signedTextInputs.map((c) => ({ ...c, expected_hex: signedText030(c).toString('hex') }));

// ---------------------------------------------------------------------------
// Canonical-request cases (contract section 5)
//
// `expected_utf8` is written by hand from the contract; the script only
// confirms it. `node_model` is true when the request has no object below the
// top level, so it can be expressed in the SDKs whose request values are SPL
// nodes (Rust, Java, C#), which have no map variant.
// ---------------------------------------------------------------------------

const U = String.fromCodePoint;
const canonicalInputs = [
  {
    name: 'keys_sorted',
    claim: 'Object members are sorted by key.',
    request_json: '{"b":1,"a":2}',
    expected_utf8: '{"a":2,"b":1}',
  },
  {
    name: 'whitespace_removed',
    claim: 'No whitespace is written between tokens; whitespace inside strings is kept.',
    request_json: '{ "payee" : "Tallis  Freight" ,\n\t"amount" : 1250 }',
    expected_utf8: '{"amount":1250,"payee":"Tallis  Freight"}',
  },
  {
    name: 'payment_request',
    claim: 'A typical payment request.',
    request_json: '{"reference":"NL-2026-0042","payee":"Tallis Freight","currency":"EUR","amount":1250,"action":"payments.create"}',
    expected_utf8: '{"action":"payments.create","amount":1250,"currency":"EUR","payee":"Tallis Freight","reference":"NL-2026-0042"}',
  },
  {
    name: 'key_order_at_depth',
    claim: 'Sorting applies to objects at every depth, including objects inside arrays.',
    request_json: '{"z":{"b":[{"d":1,"c":2}],"a":null},"a":true}',
    expected_utf8: '{"a":true,"z":{"a":null,"b":[{"c":2,"d":1}]}}',
  },
  {
    name: 'array_order_kept',
    claim: 'Array elements keep their order, at every depth.',
    request_json: '{"items":[3,1,2,["b","a"],[]]}',
    expected_utf8: '{"items":[3,1,2,["b","a"],[]]}',
  },
  {
    name: 'key_prefixes_and_case',
    claim: 'The empty key sorts first, uppercase before lowercase, a prefix before its extension.',
    request_json: '{"ab":1,"a":2,"":3,"B":4}',
    expected_utf8: '{"":3,"B":4,"a":2,"ab":1}',
  },
  {
    name: 'code_point_order_not_utf16_order',
    claim: 'U+FB01 sorts before U+1F600 (code point order); in UTF-16 code unit order it would sort after.',
    request_json: '{"' + U(0x1f600) + '":1,"' + U(0xfb01) + '":2}',
    expected_utf8: '{"' + U(0xfb01) + '":2,"' + U(0x1f600) + '":1}',
  },
  {
    name: 'code_point_order_escaped_input',
    claim: 'The same keys written as JSON escapes give the same bytes.',
    request_json: '{"\\ud83d\\ude00":1,"\\ufb01":2}',
    expected_utf8: '{"' + U(0xfb01) + '":2,"' + U(0x1f600) + '":1}',
  },
  {
    name: 'control_characters_escaped',
    claim: 'U+0000 to U+001F are written as \\u00xx in lowercase hex, never as \\n, \\t, \\b, \\f or \\r; U+007F and space are literal.',
    request_json: '{"s":"\\u0000\\u0001\\b\\t\\n\\f\\r\\u001F\\u007f "}',
    expected_utf8: '{"s":"\\u0000\\u0001\\u0008\\u0009\\u000a\\u000c\\u000d\\u001f' + U(0x7f) + ' "}',
  },
  {
    name: 'quote_and_backslash_escaped',
    claim: 'Only the quote and the backslash get a short escape; slash, <, > and & are literal.',
    request_json: '{"s":"say \\"hi\\" \\\\ \\/ <&>"}',
    expected_utf8: '{"s":"say \\"hi\\" \\\\ / <&>"}',
  },
  {
    name: 'non_ascii_literal',
    claim: 'Non-ASCII text is written literally as UTF-8, including U+2028 and characters beyond the BMP.',
    request_json: '{"payee":"Zo\\u00eb M' + U(0xfc) + 'ller ' + U(0x682a, 0x5f0f, 0x4f1a, 0x793e) + ' \\u2028 ' + U(0x1f600) + '"}',
    expected_utf8: '{"payee":"Zo' + U(0xeb) + ' M' + U(0xfc) + 'ller ' + U(0x682a, 0x5f0f, 0x4f1a, 0x793e) + ' ' + U(0x2028) + ' ' + U(0x1f600) + '"}',
  },
  {
    name: 'keys_escaped_but_sorted_unescaped',
    claim: 'Keys are escaped like any string, and sorted by their own code points, not by their escaped text.',
    request_json: '{"!":1,"\\u0001":2,"\\"":3}',
    expected_utf8: '{"\\u0001":2,"!":1,"\\"":3}',
  },
  {
    name: 'integer_100',
    claim: '100 is written as 100.',
    request_json: '{"amount":100}',
    expected_utf8: '{"amount":100}',
  },
  {
    name: 'float_100_point_0',
    claim: '100.0 is the same request as 100.',
    request_json: '{"amount":100.0}',
    expected_utf8: '{"amount":100}',
  },
  {
    name: 'number_spellings',
    claim: 'Integer values are written in plain decimal however they were spelled; negative zero is 0.',
    request_json: '{"a":1e2,"b":1E+2,"c":1000e-1,"d":-0,"e":-0.0,"f":0,"g":-7,"h":9.007199254740991e15}',
    expected_utf8: '{"a":100,"b":100,"c":100,"d":0,"e":0,"f":0,"g":-7,"h":9007199254740991}',
  },
  {
    name: 'integer_limit',
    claim: 'Magnitude 9007199254740991 is allowed, positive and negative.',
    request_json: '{"max":9007199254740991,"min":-9007199254740991}',
    expected_utf8: '{"max":9007199254740991,"min":-9007199254740991}',
  },
  {
    name: 'literals',
    claim: 'true, false and null are written as such.',
    request_json: '{"t":true,"f":false,"n":null}',
    expected_utf8: '{"f":false,"n":null,"t":true}',
  },
  {
    name: 'empty_request',
    claim: 'An empty request is {}.',
    request_json: '{}',
    expected_utf8: '{}',
  },
  {
    name: 'empty_values',
    claim: 'Empty string, empty array and empty object are kept.',
    request_json: '{"s":"","a":[],"o":{}}',
    expected_utf8: '{"a":[],"o":{},"s":""}',
  },
];

const canonicalRejectInputs = [
  { name: 'fraction', claim: 'A fractional number cannot be canonicalized.', request_json: '{"amount":12.5}' },
  { name: 'small_fraction', claim: 'A fraction below one cannot be canonicalized.', request_json: '{"amount":0.1}' },
  { name: 'tiny_fraction_exponent', claim: 'A fraction written with an exponent cannot be canonicalized.', request_json: '{"amount":1e-7}' },
  { name: 'one_over_the_limit', claim: '9007199254740992 is over the integer limit.', request_json: '{"amount":9007199254740992}' },
  { name: 'one_under_the_negative_limit', claim: '-9007199254740992 is over the integer limit in magnitude.', request_json: '{"amount":-9007199254740992}' },
  { name: 'huge_number', claim: '1e300 is over the integer limit.', request_json: '{"amount":1e300}' },
  { name: 'fraction_in_nested_array', claim: 'A fraction is refused at depth inside arrays.', request_json: '{"items":[1,[2,0.5]]}' },
  { name: 'fraction_in_nested_object', claim: 'A fraction is refused at depth inside objects.', request_json: '{"items":[1,2,{"price":0.5}]}' },
];

const hasNestedObject = (v, depth = 0) =>
  v !== null && typeof v === 'object'
    ? (!Array.isArray(v) && depth > 0) || Object.values(v).some((x) => hasNestedObject(x, depth + 1))
    : false;
const nodeModel = (requestJson) => !hasNestedObject(JSON.parse(requestJson));

const canonicalCases = canonicalInputs.map((c) => ({
  name: c.name,
  claim: c.claim,
  request_json: c.request_json,
  node_model: nodeModel(c.request_json),
  expected_utf8: c.expected_utf8,
  expected_hex: canonicalRequest(c.request_json).toString('hex'),
}));
const canonicalRejections = canonicalRejectInputs.map((c) => ({ ...c, node_model: nodeModel(c.request_json) }));

// ---------------------------------------------------------------------------
// Tokens used by the proof and verification cases. None carries `expires`,
// so no verification outcome depends on a clock.
// ---------------------------------------------------------------------------

const F_BEARER = { policy: POLICY };
const F_HOLDER = { policy: POLICY, pop_key: H.public_key_hex };

const tokBearer = mint030(A, F_BEARER);
const tokHolder = mint030(A, F_HOLDER);
const tokHolderWider = mint030(A, { policy: POLICY_WIDER, pop_key: H.public_key_hex });
const tokBearerByB = mint030(B, F_BEARER);
const tokBearerByRogue = mint030(R, F_BEARER);
const tokLegacyBearer = mint020(A, F_BEARER);

const proofHolder = presentationSignature(H, tokHolder, REQ, CHALLENGE);

// ---------------------------------------------------------------------------
// Proof cases (contract section 6)
// ---------------------------------------------------------------------------

function proofCase(name, claim, issuer, fields, requestJson, challenge) {
  const token = mint030(issuer, fields);
  const st = signedText030(fields);
  const cr = canonicalRequest(requestJson);
  return {
    name,
    claim,
    issuer_seed_hex: issuer.seed_hex,
    holder_seed_hex: H.seed_hex,
    token,
    request_json: requestJson,
    node_model: nodeModel(requestJson),
    challenge,
    signed_text_sha256: sha256Hex(st),
    canonical_request_sha256: sha256Hex(cr),
    proof_text_hex: proofText(st, cr, challenge).toString('hex'),
    expected_presentation_signature: presentationSignature(H, fields, requestJson, challenge),
  };
}

const proofCases = [
  proofCase('payment_request', 'The proof for a holder-bound token, a request and a challenge.', A, F_HOLDER, REQ, CHALLENGE),
  proofCase('request_field_changed', 'Changing one request field changes the proof.', A, F_HOLDER, REQ_AMOUNT_CHANGED, CHALLENGE),
  proofCase('challenge_changed', 'Changing the challenge changes the proof.', A, F_HOLDER, REQ, CHALLENGE_OTHER),
  proofCase('other_token_same_holder', 'A different token for the same holder gives a different proof.', A, { policy: POLICY_WIDER, pop_key: H.public_key_hex }, REQ, CHALLENGE),
  proofCase('request_members_reordered', 'Member order in the request does not change the proof.', A, F_HOLDER,
    '{"reference":"NL-2026-0042","payee":"Tallis Freight","currency":"EUR","amount":1250,"action":"payments.create"}', CHALLENGE),
  proofCase('amount_written_as_float', 'A request with amount 1250.0 has the same proof as one with amount 1250.', A, F_HOLDER,
    '{"action":"payments.create","amount":1250.0,"currency":"EUR","payee":"Tallis Freight","reference":"NL-2026-0042"}', CHALLENGE),
  proofCase('non_ascii_request_and_challenge', 'Non-ASCII request text and challenge are hashed as UTF-8.', A, F_HOLDER,
    '{"action":"payments.create","amount":300,"payee":"Zo' + U(0xeb) + ' M' + U(0xfc) + 'ller ' + U(0x682a, 0x5f0f, 0x4f1a, 0x793e) + '"}',
    'challenge-' + U(0x3a9) + '-' + U(0x1f600) + '-42'),
  proofCase('nested_request', 'A request with nested objects is canonicalized at depth before hashing.', A, F_HOLDER,
    '{"action":"payments.create","amount":1250,"route":{"to":"Rotterdam","from":"Gdansk","stops":[{"port":"Kiel","order":1}]}}', CHALLENGE),
];

// ---------------------------------------------------------------------------
// Verification cases (contract sections 1, 3, 4, 6, 7)
//
// `expected` is written by hand from the contract; PART 2 confirms it with a
// reference verifier. Each attack has exactly one fault. Cases in group
// "check_order" deliberately carry two faults and state which the contract's
// check order reports.
// ---------------------------------------------------------------------------

const ALLOW = { allow: true, error: null };
const DENY = { allow: false, error: null }; // the policy was evaluated and said no
const refuse = (error) => ({ allow: false, error });

const verificationCases = [];
function vcase(name, group, claim, token, expected, opts = {}) {
  verificationCases.push({
    name,
    group,
    claim,
    token,
    request_json: opts.request ?? REQ,
    trusted_keys: 'trusted' in opts ? opts.trusted : [A.public_key_hex],
    presentation_signature: opts.sig ?? null,
    challenge: opts.challenge ?? null,
    allow_legacy_bearer: opts.legacy ?? false,
    now: NOW,
    expected,
  });
}
const PROOF = { sig: proofHolder, challenge: CHALLENGE };

// --- positive controls
vcase('bearer_valid', 'positive', 'A valid 0.3.0 bearer token from a trusted issuer is allowed.', tokBearer, ALLOW);
vcase('holder_valid', 'positive', 'A holder-bound token with the right proof, request and challenge is allowed.', tokHolder, ALLOW, PROOF);
vcase('bearer_policy_denies', 'positive', 'A valid bearer token whose policy says no is denied.', tokBearer, DENY, { request: REQ_OVER_LIMIT });
vcase('holder_policy_denies', 'positive', 'A holder-bound token with a valid proof for a request the policy refuses is denied.', tokHolder, DENY,
  { request: REQ_OVER_LIMIT, sig: presentationSignature(H, tokHolder, REQ_OVER_LIMIT, CHALLENGE), challenge: CHALLENGE });
vcase('rotation_token_signed_by_second_key', 'positive', 'With two trusted keys, a token signed by the second is allowed.', tokBearerByB, ALLOW,
  { trusted: [A.public_key_hex, B.public_key_hex] });
vcase('rotation_token_signed_by_first_key', 'positive', 'With two trusted keys, a token signed by the first is allowed.', tokBearer, ALLOW,
  { trusted: [A.public_key_hex, B.public_key_hex] });
vcase('trusted_key_uppercase_hex', 'positive', 'Trusted keys are compared as bytes: an uppercase trusted key matches.', tokBearer, ALLOW,
  { trusted: [A.public_key_hex.toUpperCase()] });
vcase('token_public_key_uppercase_hex', 'positive', 'Trusted keys are compared as bytes: an uppercase public_key in the token matches.',
  { ...tokBearer, public_key: A.public_key_hex.toUpperCase() }, ALLOW);
vcase('bearer_ignores_supplied_proof', 'positive', 'A bearer token ignores a supplied presentation signature and challenge.', tokBearer, ALLOW,
  { sig: flipFirstByte(proofHolder), challenge: CHALLENGE });
vcase('bearer_fractional_request', 'positive', 'A bearer token does not canonicalize the request: a fractional amount is evaluated normally.', tokBearer, ALLOW,
  { request: REQ_FRACTION });
vcase('bearer_empty_pop_key', 'positive', 'A 0.3.0 token whose pop_key is an empty string is a bearer token: it verifies and proof inputs are ignored.',
  { ...tokBearer, pop_key: '' }, ALLOW, { sig: flipFirstByte(proofHolder), challenge: CHALLENGE });
vcase('policy_whitespace_trimmed', 'positive', 'A token whose policy has surrounding whitespace verifies: the trimmed policy was signed.',
  mint030(A, { policy: ' \n\t' + POLICY + ' \n ' }), ALLOW);
vcase('legacy_bearer_allowed_with_switch', 'positive', 'A holderless 0.2.0 token is accepted when the caller switches on allow legacy bearer.', tokLegacyBearer, ALLOW,
  { legacy: true });
vcase('legacy_bearer_null_pop_key_allowed_with_switch', 'positive', 'A 0.2.0 token whose pop_key is JSON null names no holder.',
  { ...tokLegacyBearer, pop_key: null }, ALLOW, { legacy: true });
vcase('legacy_bearer_policy_denies', 'positive', 'An admitted legacy bearer token is still subject to its policy.', tokLegacyBearer, DENY,
  { legacy: true, request: REQ_OVER_LIMIT });

// --- hole 1: the holder key is signed
vcase('holder_key_deleted', 'holder_key_signed', 'Deleting pop_key from a holder-bound token breaks the issuer signature.',
  without(tokHolder, 'pop_key'), refuse('invalid signature'));
vcase('holder_key_swapped_for_thief', 'holder_key_signed', "Swapping pop_key for the thief's key breaks the issuer signature, even with a valid proof by the thief.",
  { ...tokHolder, pop_key: T.public_key_hex }, refuse('invalid signature'),
  { sig: presentationSignature(T, { ...F_HOLDER, pop_key: T.public_key_hex }, REQ, CHALLENGE), challenge: CHALLENGE });
vcase('holder_key_added_to_bearer', 'holder_key_signed', 'Adding a pop_key to a bearer token breaks the issuer signature.',
  { ...tokBearer, pop_key: T.public_key_hex }, refuse('invalid signature'),
  { sig: presentationSignature(T, { ...F_BEARER, pop_key: T.public_key_hex }, REQ, CHALLENGE), challenge: CHALLENGE });

// --- hole 2: the caller supplies the trusted issuer keys
vcase('self_signed_by_untrusted_key', 'trusted_keys', 'A token minted by an untrusted key that carries its own public_key is refused.',
  tokBearerByRogue, refuse('untrusted issuer key'));
vcase('trusted_keys_empty', 'trusted_keys', 'An empty trusted key list refuses every token.', tokBearer, refuse('no trusted keys'), { trusted: [] });
vcase('trusted_keys_missing', 'trusted_keys', 'A missing trusted key list refuses every token.', tokBearer, refuse('no trusted keys'), { trusted: null });
vcase('issuer_not_in_trusted_list', 'trusted_keys', 'A valid token whose issuer is not in the trusted list is refused.', tokBearer,
  refuse('untrusted issuer key'), { trusted: [B.public_key_hex] });
vcase('token_without_public_key', 'trusted_keys', 'A token with no public_key is refused.', without(tokBearer, 'public_key'), refuse('untrusted issuer key'));
vcase('forged_token_claims_trusted_key', 'trusted_keys', "A token signed by an untrusted key but naming the trusted issuer's public_key fails the signature check.",
  { ...tokBearerByRogue, public_key: A.public_key_hex }, refuse('invalid signature'));
vcase('public_key_swapped_to_other_trusted_key', 'trusted_keys', 'The signature is checked with the key the token names, not with any trusted key.',
  { ...tokBearer, public_key: B.public_key_hex }, refuse('invalid signature'), { trusted: [A.public_key_hex, B.public_key_hex] });

// --- issuer signature covers the token
vcase('policy_widened', 'issuer_signature', 'Editing the policy breaks the issuer signature.', { ...tokBearer, policy: POLICY_WIDER }, refuse('invalid signature'));
vcase('signature_corrupted', 'issuer_signature', 'A corrupted issuer signature is refused.',
  { ...tokBearer, signature: flipFirstByte(tokBearer.signature) }, refuse('invalid signature'));
vcase('sealed_flag_flipped', 'issuer_signature', 'Flipping sealed breaks the issuer signature.', { ...tokBearer, sealed: true }, refuse('invalid signature'));
vcase('nul_in_policy', 'issuer_signature', 'A field containing NUL makes the token invalid even when the joined text is correctly signed.',
  mint030(A, { policy: POLICY + '\0(or)' }), refuse('invalid signature'));
vcase('nul_in_merkle_root', 'issuer_signature', 'A NUL in merkle_root makes the token invalid even when the joined text is correctly signed.',
  mint030(A, { policy: POLICY, merkle_root: 'ab\0cd' }), refuse('invalid signature'));

// --- hole 3: the proof is bound to the request and the challenge
vcase('proof_replayed_with_changed_request', 'holder_proof', 'A captured proof does not carry over to a request with one field changed.', tokHolder,
  refuse('invalid presentation signature'), { ...PROOF, request: REQ_AMOUNT_CHANGED });
vcase('proof_replayed_with_other_challenge', 'holder_proof', 'A captured proof does not carry over to a different challenge.', tokHolder,
  refuse('invalid presentation signature'), { sig: proofHolder, challenge: CHALLENGE_OTHER });
vcase('proof_replayed_on_other_token', 'holder_proof', 'A captured proof does not carry over to another token of the same holder.', tokHolderWider,
  refuse('invalid presentation signature'), PROOF);
vcase('proof_missing', 'holder_proof', 'A holder-bound token without a presentation signature is refused.', tokHolder,
  refuse('PoP binding requires presentation signature'), { challenge: CHALLENGE });
vcase('proof_empty_string', 'holder_proof', 'An empty presentation signature is the same as a missing one.', tokHolder,
  refuse('PoP binding requires presentation signature'), { sig: '', challenge: CHALLENGE });
vcase('challenge_missing', 'holder_proof', 'A holder-bound token without a challenge is refused.', tokHolder,
  refuse('PoP binding requires challenge'), { sig: proofHolder });
vcase('challenge_empty', 'holder_proof', 'An empty challenge is refused.', tokHolder, refuse('PoP binding requires challenge'),
  { sig: proofHolder, challenge: '' });
vcase('challenge_contains_nul', 'holder_proof', 'A challenge containing NUL is refused.', tokHolder, refuse('PoP binding requires challenge'),
  { sig: proofHolder, challenge: 'nw-challenge\0' + CHALLENGE });
vcase('proof_by_other_key', 'holder_proof', 'A proof over the right token, request and challenge made by a key other than the signed holder key is refused.', tokHolder,
  refuse('invalid presentation signature'), { sig: presentationSignature(T, tokHolder, REQ, CHALLENGE), challenge: CHALLENGE });
vcase('proof_corrupted', 'holder_proof', 'A corrupted presentation signature is refused.', tokHolder, refuse('invalid presentation signature'),
  { sig: flipFirstByte(proofHolder), challenge: CHALLENGE });
vcase('holder_request_not_canonicalizable', 'holder_proof', 'A holder-bound token with a fractional amount in the request is refused.', tokHolder,
  refuse('request cannot be canonicalized'), { ...PROOF, request: REQ_FRACTION });
vcase('holder_request_number_over_limit', 'holder_proof', 'A holder-bound token with a number over the integer limit in the request is refused.', tokHolder,
  refuse('request cannot be canonicalized'),
  { ...PROOF, request: '{"action":"payments.create","amount":1250,"batch":9007199254740992}' });

// --- versions and legacy tokens
const tokLegacyNamesHolder = mint020(A, F_HOLDER);
vcase('legacy_names_holder_switch_off', 'legacy', 'A 0.2.0 token naming a holder is refused by default.', tokLegacyNamesHolder, refuse('legacy token names a holder'));
vcase('legacy_names_holder_switch_on', 'legacy', 'A 0.2.0 token naming a holder is refused even with allow legacy bearer on.', tokLegacyNamesHolder,
  refuse('legacy token names a holder'), { legacy: true });
vcase('legacy_names_holder_with_proof', 'legacy', 'A 0.2.0 token naming a holder is refused even when the holder presents a proof.', tokLegacyNamesHolder,
  refuse('legacy token names a holder'), { legacy: true, ...PROOF });
vcase('legacy_empty_pop_key_refused_by_default', 'legacy', 'A 0.2.0 token whose pop_key is an empty string is holderless: refused by default like any legacy token.',
  { ...tokLegacyBearer, pop_key: '' }, refuse('legacy token refused'));
vcase('legacy_empty_pop_key_allowed_with_switch', 'legacy', 'A 0.2.0 token whose pop_key is an empty string is holderless: admitted with the switch on.',
  { ...tokLegacyBearer, pop_key: '' }, ALLOW, { legacy: true });
vcase('legacy_bearer_refused_by_default', 'legacy', 'A holderless 0.2.0 token is refused unless the caller opts in.', tokLegacyBearer, refuse('legacy token refused'));
vcase('downgrade_holder_token_relabelled_legacy', 'legacy', 'A 0.3.0 holder-bound token relabelled 0.2.0 with its holder key stripped is refused with the switch on.',
  { ...without(tokHolder, 'pop_key'), version: '0.2.0' }, refuse('invalid signature'), { legacy: true });
vcase('downgrade_bearer_token_relabelled_legacy', 'legacy', 'A 0.3.0 bearer token relabelled 0.2.0 is refused with the switch on.',
  { ...tokBearer, version: '0.2.0' }, refuse('invalid signature'), { legacy: true });
vcase('legacy_token_relabelled_current', 'legacy', 'A 0.2.0 token relabelled 0.3.0 is refused.', { ...tokLegacyBearer, version: '0.3.0' }, refuse('invalid signature'));
vcase('legacy_bearer_untrusted_issuer', 'legacy', 'An admitted legacy token must still come from a trusted issuer.', mint020(R, F_BEARER),
  refuse('untrusted issuer key'), { legacy: true });
vcase('legacy_bearer_policy_edited', 'legacy', 'An admitted legacy token must still carry a valid issuer signature.',
  { ...tokLegacyBearer, policy: POLICY_WIDER }, refuse('invalid signature'), { legacy: true });
vcase('version_unknown_newer', 'version', 'An unknown newer version is refused.', { ...tokBearer, version: '0.4.0' }, refuse('unsupported token version'));
vcase('version_unknown_older', 'version', 'An unknown older version is refused.', { ...tokBearer, version: '0.1.0' }, refuse('unsupported token version'));
vcase('version_unknown_with_switch_on', 'version', 'The legacy switch admits only 0.2.0.', { ...tokBearer, version: '0.1.0' },
  refuse('unsupported token version'), { legacy: true });
vcase('version_empty', 'version', 'An empty version is refused.', { ...tokBearer, version: '' }, refuse('unsupported token version'));
vcase('version_missing', 'version', 'A token with no version is refused.', without(tokBearer, 'version'), refuse('unsupported token version'));

// --- check order (two faults each; the contract's order decides)
vcase('order_no_keys_before_version', 'check_order', 'No trusted keys is reported before an unsupported version.',
  { ...tokBearer, version: '0.4.0' }, refuse('no trusted keys'), { trusted: [] });
vcase('order_version_before_issuer', 'check_order', 'An unsupported version is reported before an untrusted issuer.',
  { ...tokBearerByRogue, version: '0.4.0' }, refuse('unsupported token version'));
vcase('order_legacy_holder_before_issuer', 'check_order', 'A legacy token naming a holder is reported before an untrusted issuer.',
  mint020(R, F_HOLDER), refuse('legacy token names a holder'), { legacy: true });
vcase('order_legacy_refused_before_issuer', 'check_order', 'A refused legacy token is reported before an untrusted issuer.',
  mint020(R, F_BEARER), refuse('legacy token refused'));
vcase('order_issuer_before_signature', 'check_order', 'An untrusted issuer is reported before a bad signature.',
  { ...tokBearerByRogue, policy: POLICY_WIDER }, refuse('untrusted issuer key'));
vcase('order_signature_before_proof', 'check_order', 'A bad issuer signature is reported before a missing proof.',
  { ...tokHolder, policy: POLICY_WIDER }, refuse('invalid signature'));
vcase('order_missing_proof_before_missing_challenge', 'check_order', 'With neither a presentation signature nor a challenge, the missing signature is reported.', tokHolder,
  refuse('PoP binding requires presentation signature'));
vcase('order_missing_challenge_before_canonicalization', 'check_order', 'A missing challenge is reported before a request that cannot be canonicalized.', tokHolder,
  refuse('PoP binding requires challenge'), { sig: proofHolder, request: REQ_FRACTION });
vcase('order_proof_before_policy', 'check_order', 'A missing proof is reported before the policy is evaluated.', tokHolder,
  refuse('PoP binding requires presentation signature'), { request: REQ_OVER_LIMIT, challenge: CHALLENGE });
vcase('order_bad_proof_before_policy', 'check_order', 'A proof for another request is reported before the policy is evaluated.', tokHolder,
  refuse('invalid presentation signature'), { ...PROOF, request: REQ_OVER_LIMIT });

// ---------------------------------------------------------------------------
// The document
// ---------------------------------------------------------------------------

const publicKeyInfo = (k) => ({ label: k.label, role: k.role, seed_hex: k.seed_hex, public_key_hex: k.public_key_hex });

const doc = {
  description:
    'Cross-SDK vectors for agent-safe token format 0.3.0 (holder binding). Written from the public contract, independently of every SDK. All keys and companies are made up. Regenerate with: node examples/crypto/generate_holder_binding_vectors.mjs',
  token_version: '0.3.0',
  notes: {
    private_keys: 'seed_hex values are 32-byte Ed25519 seeds, as in ed25519_vectors.json.',
    request_json: 'Requests are JSON text so that each SDK parses them itself (100 and 100.0 stay distinct inputs).',
    node_model: 'true when the request has no object below the top level and so can be expressed as SPL nodes (Rust, Java, C#).',
    expected: 'allow true: allowed. allow false with error null: the policy was evaluated and denied. allow false with an error: refused with exactly that contract error string.',
    check_order: 'Cases in group check_order carry two faults on purpose; every other refused case has exactly one.',
    holder: 'A token names a holder when pop_key is a non-empty string. Absent, null and empty-string pop_key all mean a bearer token.',
    ed25519_valid_triples: 'Every genuinely valid (public key, message, signature) triple the verification cases hand to the Ed25519 check: issuer signatures over the signed text and holder proofs over the SHA-256 of the proof text. For SDKs whose caller supplies the check.',
    trusted_keys_null: 'trusted_keys null means the caller supplied no list at all.',
  },
  keys: Object.fromEntries(Object.entries(KEYS).map(([n, k]) => [n, publicKeyInfo(k)])),
  signed_text_cases: signedTextCases,
  canonical_request_cases: canonicalCases,
  canonical_request_rejections: canonicalRejections,
  proof_cases: proofCases,
  verification_cases: verificationCases,
};

// ===========================================================================
// PART 2: independent self-check
//
// Nothing below calls a PART 1 function. It reads `doc` the way an SDK test
// would, plus its own second implementations.
// ===========================================================================

const failures = [];
const check = (ok, msg) => { if (!ok) failures.push(msg); };

// --- 2a. Ed25519 through node:crypto matches RFC 8032 section 7.1, TEST 1.
function rawPublicKey(hex) {
  if (typeof hex !== 'string' || !/^[0-9a-fA-F]{64}$/.test(hex)) return null;
  return createPublicKey({ key: Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), Buffer.from(hex, 'hex')]), format: 'der', type: 'spki' });
}
function edVerify(bytes, sigHex, pubHex) {
  const key = rawPublicKey(pubHex);
  if (!key || typeof sigHex !== 'string' || !/^[0-9a-fA-F]{128}$/.test(sigHex)) return false;
  return verify(null, bytes, key, Buffer.from(sigHex, 'hex'));
}
function signWithSeed(seedHex, bytes) {
  const key = createPrivateKey({ key: Buffer.from('302e020100300506032b657004220420' + seedHex, 'hex'), format: 'der', type: 'pkcs8' });
  return sign(null, bytes, key).toString('hex');
}
{
  const seed = '9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60';
  const pub = 'd75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a';
  const sig = 'e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b';
  check(signWithSeed(seed, Buffer.alloc(0)) === sig, 'RFC 8032 TEST 1: signature from seed');
  check(edVerify(Buffer.alloc(0), sig, pub), 'RFC 8032 TEST 1: verification');
}

// --- 2b. Keys: five distinct keys, each seed producing its public key.
{
  const pubs = Object.values(doc.keys).map((k) => k.public_key_hex);
  check(new Set(pubs).size === pubs.length, 'keys are not distinct');
  for (const [name, k] of Object.entries(doc.keys)) {
    const probe = Buffer.from('probe:' + name);
    check(edVerify(probe, signWithSeed(k.seed_hex, probe), k.public_key_hex), `key ${name}: seed and public key do not match`);
  }
}

// --- 2c. Signed text, checked by taking the expected bytes apart.
function splitOnNul(buf) {
  const parts = [];
  let start = 0;
  for (let i = 0; i <= buf.length; i++) {
    if (i === buf.length || buf[i] === 0) {
      parts.push(buf.subarray(start, i).toString('utf8'));
      start = i + 1;
    }
  }
  return parts;
}
const stripWs = (s) => s.replace(/^[ \t\n\r]+/, '').replace(/[ \t\n\r]+$/, '');
for (const c of doc.signed_text_cases) {
  const parts = splitOnNul(Buffer.from(c.expected_hex, 'hex'));
  const want = ['agent-safe-token', '0.3.0', stripWs(c.policy), c.merkle_root === null ? '' : c.merkle_root,
    c.hash_chain_commitment === null ? '' : c.hash_chain_commitment, c.sealed === true ? '1' : '0',
    c.expires === null ? '' : c.expires, c.pop_key === null ? '' : c.pop_key];
  check(parts.length === 8, `signed text ${c.name}: ${parts.length} fields`);
  want.forEach((w, i) => check(parts[i] === w, `signed text ${c.name}: field ${i + 1}`));
}
{
  const hexes = doc.signed_text_cases.map((c) => c.expected_hex);
  // policy_whitespace_trimmed is meant to equal holder_minimal; all others differ.
  const byName = Object.fromEntries(doc.signed_text_cases.map((c) => [c.name, c.expected_hex]));
  check(byName.policy_whitespace_trimmed === byName.holder_minimal, 'trimmed policy should sign the same text as the untrimmed one');
  check(new Set(hexes).size === hexes.length - 1, 'signed text cases are not pairwise distinct');
}

// --- 2d. Canonical request: a second canonicalizer that reads the JSON text
// itself (no JSON.parse), keeps numbers as exact decimals, and writes bytes.
class Uncanonical extends Error {}
function canonicalizeText(text) {
  const cps = Array.from(text, (ch) => ch.codePointAt(0));
  let i = 0;
  const out = [];
  const peek = () => cps[i];
  const ws = () => { while (cps[i] === 0x20 || cps[i] === 0x09 || cps[i] === 0x0a || cps[i] === 0x0d) i++; };
  const expect = (word) => { for (const ch of word) { if (cps[i++] !== ch.codePointAt(0)) throw new SyntaxError('bad literal'); } };
  const pushCp = (cp, into) => {
    if (cp < 0x80) into.push(cp);
    else if (cp < 0x800) into.push(0xc0 | (cp >> 6), 0x80 | (cp & 0x3f));
    else if (cp < 0x10000) into.push(0xe0 | (cp >> 12), 0x80 | ((cp >> 6) & 0x3f), 0x80 | (cp & 0x3f));
    else into.push(0xf0 | (cp >> 18), 0x80 | ((cp >> 12) & 0x3f), 0x80 | ((cp >> 6) & 0x3f), 0x80 | (cp & 0x3f));
  };
  const hex4 = () => {
    let v = 0;
    for (let k = 0; k < 4; k++) {
      const d = parseInt(String.fromCodePoint(cps[i++]), 16);
      if (Number.isNaN(d)) throw new SyntaxError('bad \\u escape');
      v = v * 16 + d;
    }
    return v;
  };
  // Returns the decoded string as an array of code points.
  const readString = () => {
    if (cps[i++] !== 0x22) throw new SyntaxError('expected string');
    const s = [];
    for (;;) {
      let cp = cps[i++];
      if (cp === undefined) throw new SyntaxError('unterminated string');
      if (cp === 0x22) return s;
      if (cp === 0x5c) {
        const e = String.fromCodePoint(cps[i++]);
        if (e === 'u') {
          cp = hex4();
          if (cp >= 0xd800 && cp <= 0xdbff) {
            if (cps[i] === 0x5c && cps[i + 1] === 0x75) {
              i += 2;
              const lo = hex4();
              if (lo < 0xdc00 || lo > 0xdfff) throw new Uncanonical('lone surrogate');
              cp = 0x10000 + ((cp - 0xd800) << 10) + (lo - 0xdc00);
            } else throw new Uncanonical('lone surrogate');
          } else if (cp >= 0xdc00 && cp <= 0xdfff) throw new Uncanonical('lone surrogate');
        } else {
          const map = { '"': 0x22, '\\': 0x5c, '/': 0x2f, b: 8, f: 12, n: 10, r: 13, t: 9 };
          if (!(e in map)) throw new SyntaxError('bad escape');
          cp = map[e];
        }
      } else if (cp >= 0xd800 && cp <= 0xdfff) throw new Uncanonical('lone surrogate');
      s.push(cp);
    }
  };
  const writeString = (s, into) => {
    into.push(0x22);
    for (const cp of s) {
      if (cp === 0x22 || cp === 0x5c) into.push(0x5c, cp);
      else if (cp <= 0x1f) for (const ch of '\\u00' + '0123456789abcdef'[cp >> 4] + '0123456789abcdef'[cp & 15]) into.push(ch.charCodeAt(0));
      else pushCp(cp, into);
    }
    into.push(0x22);
  };
  const cmpCps = (a, b) => {
    for (let k = 0; k < a.length && k < b.length; k++) if (a[k] !== b[k]) return a[k] - b[k];
    return a.length - b.length;
  };
  const number = (into) => {
    const m = /^(-?)(0|[1-9][0-9]*)(?:\.([0-9]+))?(?:[eE]([+-]?[0-9]+))?/.exec(String.fromCodePoint(...cps.slice(i, i + 400)));
    if (!m) throw new SyntaxError('bad number');
    i += Array.from(m[0]).length;
    let digits = (m[2] + (m[3] ?? '')).replace(/^0+(?=.)/, '');
    let exp = BigInt(m[4] ?? '0') - BigInt((m[3] ?? '').length);
    if (/^0+$/.test(digits)) { into.push(0x30); return; } // zero, any sign
    while (exp < 0n && digits.endsWith('0')) { digits = digits.slice(0, -1); exp += 1n; }
    if (exp < 0n) throw new Uncanonical('fraction');
    if (BigInt(digits.length) + exp > 16n) throw new Uncanonical('over the limit');
    const mag = BigInt(digits) * 10n ** exp;
    if (mag > 9007199254740991n) throw new Uncanonical('over the limit');
    for (const ch of m[1] + mag.toString(10)) into.push(ch.charCodeAt(0));
  };
  const value = (into) => {
    ws();
    const c = peek();
    if (c === 0x7b) {
      i++;
      const members = [];
      ws();
      if (peek() === 0x7d) i++;
      else for (;;) {
        ws();
        const key = readString();
        ws();
        if (cps[i++] !== 0x3a) throw new SyntaxError('expected :');
        const bytes = [];
        value(bytes);
        members.push([key, bytes]);
        ws();
        const sep = cps[i++];
        if (sep === 0x7d) break;
        if (sep !== 0x2c) throw new SyntaxError('expected , or }');
      }
      members.sort((x, y) => cmpCps(x[0], y[0]));
      into.push(0x7b);
      members.forEach(([key, bytes], n) => {
        if (n) into.push(0x2c);
        writeString(key, into);
        into.push(0x3a);
        for (const b of bytes) into.push(b);
      });
      into.push(0x7d);
    } else if (c === 0x5b) {
      i++;
      into.push(0x5b);
      ws();
      if (peek() === 0x5d) i++;
      else for (let n = 0; ; n++) {
        if (n) into.push(0x2c);
        value(into);
        ws();
        const sep = cps[i++];
        if (sep === 0x5d) break;
        if (sep !== 0x2c) throw new SyntaxError('expected , or ]');
      }
      into.push(0x5d);
    } else if (c === 0x22) writeString(readString(), into);
    else if (c === 0x74) { expect('true'); into.push(...Buffer.from('true')); }
    else if (c === 0x66) { expect('false'); into.push(...Buffer.from('false')); }
    else if (c === 0x6e) { expect('null'); into.push(...Buffer.from('null')); }
    else number(into);
    ws();
  };
  value(out);
  if (i !== cps.length) throw new SyntaxError('trailing text');
  return Buffer.from(out);
}

for (const c of doc.canonical_request_cases) {
  const hand = Buffer.from(c.expected_utf8, 'utf8').toString('hex');
  check(c.expected_hex === hand, `canonical ${c.name}: builder disagrees with the hand-written expectation`);
  let second;
  try { second = canonicalizeText(c.request_json).toString('hex'); } catch (e) { second = 'threw ' + e.message; }
  check(second === hand, `canonical ${c.name}: second canonicalizer disagrees with the hand-written expectation (${second})`);
  check(!/[ \n\t]/.test(c.expected_utf8.replace(/"(?:[^"\\]|\\.)*"/g, '""')), `canonical ${c.name}: whitespace outside strings`);
}
for (const c of doc.canonical_request_rejections) {
  let threw = false;
  try { canonicalizeText(c.request_json); } catch (e) { threw = e instanceof Uncanonical; }
  check(threw, `rejection ${c.name}: second canonicalizer accepted it`);
  // The request is still well-formed JSON; only canonicalization refuses it.
  try { JSON.parse(c.request_json); } catch { check(false, `rejection ${c.name}: not valid JSON`); }
}
{
  // PART 1's canonicalizer is only reachable here through doc for accepted
  // cases, so confirm separately that the builder also refused each rejection.
  for (const c of canonicalRejectInputs) {
    let threw = false;
    try { canonicalRequest(c.request_json); } catch { threw = true; }
    check(threw, `rejection ${c.name}: builder accepted it`);
  }
  const byName = Object.fromEntries(doc.canonical_request_cases.map((c) => [c.name, c]));
  check(byName.integer_100.expected_hex === byName.float_100_point_0.expected_hex, '100 and 100.0 must give the same bytes');
  check(byName.code_point_order_not_utf16_order.expected_hex === byName.code_point_order_escaped_input.expected_hex, 'escaped and literal keys must agree');
  // The code point case must really separate the two orders.
  const a = String.fromCodePoint(0xfb01), b = String.fromCodePoint(0x1f600);
  check(a > b, 'code point case does not separate UTF-16 order from code point order');
  check(doc.canonical_request_cases.some((c) => !c.node_model) && doc.canonical_request_cases.some((c) => c.node_model), 'node_model flags');
}

// --- 2e. A reference verifier: a slow, plain reading of contract sections 1-7.
const REFUSALS = [
  'no trusted keys', 'unsupported token version', 'legacy token names a holder', 'legacy token refused',
  'untrusted issuer key', 'invalid signature', 'PoP binding requires presentation signature',
  'PoP binding requires challenge', 'invalid presentation signature', 'request cannot be canonicalized',
];
const sha = (buf) => createHash('sha256').update(buf).digest();
const joinNul = (fields) => Buffer.from(fields.join('\u0000'), 'utf8');
const field = (t, k) => (typeof t[k] === 'string' ? t[k] : '');

function referenceSignedText(t, version) {
  const tail = [stripWs(t.policy), field(t, 'merkle_root'), field(t, 'hash_chain_commitment'), t.sealed === true ? '1' : '0', field(t, 'expires')];
  if (tail.some((f) => f.includes('\u0000')) || field(t, 'pop_key').includes('\u0000')) return null;
  return version === '0.3.0' ? joinNul(['agent-safe-token', '0.3.0', ...tail, field(t, 'pop_key')]) : joinNul(tail);
}

// Just enough SPL for the policies used here: and, =, <=, (get req "name").
function evalPolicy(src, req) {
  const toks = src.match(/\(|\)|"[^"]*"|[^\s()]+/g);
  let p = 0;
  const read = () => {
    const t = toks[p++];
    if (t === '(') { const l = []; while (toks[p] !== ')') l.push(read()); p++; return l; }
    if (t[0] === '"') return { str: t.slice(1, -1) };
    if (/^-?[0-9.]+$/.test(t)) return Number(t);
    return t;
  };
  const ev = (n) => {
    if (!Array.isArray(n)) return typeof n === 'object' ? n.str : n;
    const [op, ...args] = n;
    if (op === 'and') return args.every((x) => ev(x) === true);
    if (op === '=') return ev(args[0]) === ev(args[1]);
    if (op === '<=') return ev(args[0]) <= ev(args[1]);
    if (op === 'get' && args[0] === 'req') return req[ev(args[1])];
    throw new Error('reference evaluator: unsupported op ' + op);
  };
  return ev(read()) === true;
}

// `checkSig(messageBytes, signatureHex, publicKeyHex)` is the Ed25519 check; it can be swapped out.
function referenceVerify(c, checkSig = edVerify) {
  const t = c.token;
  const no = (error) => ({ allow: false, error });
  // 1. trusted keys present
  if (!Array.isArray(c.trusted_keys) || c.trusted_keys.length === 0) return no('no trusted keys');
  // 2. version
  if (t.version === '0.2.0') {
    if (typeof t.pop_key === 'string' && t.pop_key !== '') return no('legacy token names a holder');
    if (c.allow_legacy_bearer !== true) return no('legacy token refused');
  } else if (t.version !== '0.3.0') return no('unsupported token version');
  // 3. issuer key trusted
  const tokenKey = typeof t.public_key === 'string' && /^([0-9a-fA-F]{2})+$/.test(t.public_key) ? Buffer.from(t.public_key, 'hex') : null;
  const trusted = tokenKey && c.trusted_keys.find((k) => Buffer.from(k, 'hex').equals(tokenKey));
  if (!trusted) return no('untrusted issuer key');
  // 4. issuer signature, checked with the trusted key
  const text = referenceSignedText(t, t.version);
  if (text === null || !checkSig(text, t.signature, trusted)) return no('invalid signature');
  // 5. expiry: no token in this file carries expires
  if (Object.hasOwn(t, 'expires')) throw new Error('verification tokens must not carry expires');
  // 6. holder proof
  const req = JSON.parse(c.request_json);
  if (t.version === '0.3.0' && typeof t.pop_key === 'string' && t.pop_key !== '') {
    if (c.presentation_signature === null || c.presentation_signature === '') return no('PoP binding requires presentation signature');
    if (c.challenge === null || c.challenge === '' || c.challenge.includes('\u0000')) return no('PoP binding requires challenge');
    let canon;
    try { canon = canonicalizeText(c.request_json); } catch (e) {
      if (e instanceof Uncanonical) return no('request cannot be canonicalized');
      throw e;
    }
    const proof = joinNul(['agent-safe-pop', '0.3.0', sha(text).toString('hex'), sha(canon).toString('hex'), c.challenge]);
    if (!checkSig(sha(proof), c.presentation_signature, t.pop_key)) return no('invalid presentation signature');
  }
  // 7. policy
  return { allow: evalPolicy(t.policy, req), error: null };
}

{
  const names = new Set();
  const seenErrors = new Set();
  for (const c of doc.verification_cases) {
    check(!names.has(c.name), `verification ${c.name}: duplicate name`);
    names.add(c.name);
    const got = referenceVerify(c);
    check(got.allow === c.expected.allow && got.error === c.expected.error,
      `verification ${c.name}: declared ${JSON.stringify(c.expected)}, reference verifier says ${JSON.stringify(got)}`);
    check(c.expected.error === null || REFUSALS.includes(c.expected.error), `verification ${c.name}: error is not a contract string`);
    check(!(c.expected.allow && c.expected.error !== null), `verification ${c.name}: allowed with an error`);
    check(typeof c.now === 'string', `verification ${c.name}: no fixed now`);
    if (c.expected.error) seenErrors.add(c.expected.error);
  }
  for (const e of REFUSALS) check(seenErrors.has(e), `no verification case expects "${e}"`);
  check(doc.verification_cases.some((c) => c.expected.allow), 'no allowed case');
  check(doc.verification_cases.some((c) => !c.expected.allow && c.expected.error === null), 'no policy-denied case');

  // One-fault evidence for the replay attacks: the same token and proof are
  // allowed once the single changed input is restored.
  const by = Object.fromEntries(doc.verification_cases.map((c) => [c.name, c]));
  const good = by.holder_valid;
  for (const [name, changed] of [
    ['proof_replayed_with_changed_request', 'request_json'],
    ['proof_replayed_with_other_challenge', 'challenge'],
    ['proof_missing', 'presentation_signature'],
    ['proof_empty_string', 'presentation_signature'],
    ['challenge_missing', 'challenge'],
    ['challenge_empty', 'challenge'],
    ['challenge_contains_nul', 'challenge'],
    ['proof_by_other_key', 'presentation_signature'],
    ['proof_corrupted', 'presentation_signature'],
    ['holder_request_not_canonicalizable', 'request_json'],
    ['proof_replayed_on_other_token', 'token'],
    ['holder_key_deleted', 'token'],
  ]) {
    const restored = { ...by[name], [changed]: good[changed] };
    if (name === 'holder_key_deleted') { restored.presentation_signature = good.presentation_signature; restored.challenge = good.challenge; }
    check(referenceVerify(restored).allow === true, `verification ${name}: restoring ${changed} does not make it valid, so it has another fault`);
    for (const k of ['token', 'request_json', 'challenge', 'presentation_signature', 'trusted_keys', 'allow_legacy_bearer']) {
      if (k === changed || name === 'holder_key_deleted') continue;
      check(JSON.stringify(by[name][k]) === JSON.stringify(good[k]), `verification ${name}: ${k} also differs from holder_valid`);
    }
  }
}

// --- 2f. Proof cases: rebuild the proof text from the token as an SDK would.
for (const c of doc.proof_cases) {
  const text = referenceSignedText(c.token, '0.3.0');
  check(edVerify(text, c.token.signature, c.token.public_key), `proof ${c.name}: token signature`);
  check(signWithSeed(c.issuer_seed_hex, text) === c.token.signature, `proof ${c.name}: token is not what the issuer seed mints`);
  check(sha(text).toString('hex') === c.signed_text_sha256, `proof ${c.name}: signed_text_sha256`);
  const canon = canonicalizeText(c.request_json);
  check(sha(canon).toString('hex') === c.canonical_request_sha256, `proof ${c.name}: canonical_request_sha256`);
  const proof = joinNul(['agent-safe-pop', '0.3.0', c.signed_text_sha256, c.canonical_request_sha256, c.challenge]);
  check(proof.toString('hex') === c.proof_text_hex, `proof ${c.name}: proof_text_hex`);
  check(signWithSeed(c.holder_seed_hex, sha(proof)) === c.expected_presentation_signature, `proof ${c.name}: expected signature`);
  check(edVerify(sha(proof), c.expected_presentation_signature, c.token.pop_key), `proof ${c.name}: does not verify under the token's pop_key`);
  check(!edVerify(proof, c.expected_presentation_signature, c.token.pop_key), `proof ${c.name}: verifies over the unhashed proof text`);
}
{
  const by = Object.fromEntries(doc.proof_cases.map((c) => [c.name, c.expected_presentation_signature]));
  const base = by.payment_request;
  check(by.request_members_reordered === base, 'reordered request must have the same proof');
  check(by.amount_written_as_float === base, 'amount 1250.0 must have the same proof as 1250');
  for (const n of ['request_field_changed', 'challenge_changed', 'other_token_same_holder']) check(by[n] !== base, `proof ${n} must differ from payment_request`);
  // The proof used by the verification cases is the first proof case.
  check(doc.verification_cases.find((c) => c.name === 'holder_valid').presentation_signature === base, 'holder_valid does not use the payment_request proof');
}

// --- 2g. ed25519_valid_triples: every genuinely valid (public key, message,
// signature) triple the verification cases hand to the Ed25519 check, for
// SDKs whose caller supplies that check (C#). Collected by running the
// reference verifier with a recording check; then confirmed sufficient by
// running it again with a check that only looks triples up.
{
  const triples = new Map();
  const tripleKey = (pub, msg, sig) => `${pub.toLowerCase()}:${msg.toString('hex')}:${sig.toLowerCase()}`;
  const recording = (msg, sigHex, pubHex) => {
    const ok = edVerify(msg, sigHex, pubHex);
    if (ok) {
      triples.set(tripleKey(pubHex, msg, sigHex), {
        public_key_hex: pubHex.toLowerCase(),
        message_hex: msg.toString('hex'),
        signature_hex: sigHex.toLowerCase(),
      });
    }
    return ok;
  };
  for (const c of doc.verification_cases) referenceVerify(c, recording);
  const lookup = (msg, sigHex, pubHex) =>
    typeof sigHex === 'string' && typeof pubHex === 'string' && triples.has(tripleKey(pubHex, msg, sigHex));
  for (const c of doc.verification_cases) {
    const got = referenceVerify(c, lookup);
    check(got.allow === c.expected.allow && got.error === c.expected.error,
      `verification ${c.name}: a triple-lookup check gives ${JSON.stringify(got)}`);
  }
  for (const t of triples.values()) {
    check(edVerify(Buffer.from(t.message_hex, 'hex'), t.signature_hex, t.public_key_hex), 'ed25519_valid_triples holds an invalid triple');
    check(t.signature_hex.length === 128 && t.public_key_hex.length === 64, 'ed25519_valid_triples: wrong length');
  }
  check(triples.size > 0, 'ed25519_valid_triples is empty');
  doc.ed25519_valid_triples = [...triples.values()];
}

// ===========================================================================
// Write
// ===========================================================================

if (failures.length) {
  console.error('Self-check failed; nothing written:');
  for (const f of failures) console.error('  - ' + f);
  process.exit(1);
}

const text = JSON.stringify(doc, null, 2) + '\n';
const counts = `${doc.signed_text_cases.length} signed-text, ${doc.canonical_request_cases.length} canonical, ` +
  `${doc.canonical_request_rejections.length} rejections, ${doc.proof_cases.length} proofs, ${doc.verification_cases.length} verification, ${doc.ed25519_valid_triples.length} valid Ed25519 triples`;

if (process.argv.includes('--check')) {
  let onDisk = null;
  try { onDisk = readFileSync(OUT, 'utf8'); } catch { /* reported below */ }
  if (onDisk !== text) {
    console.error('holder_binding_vectors.json is missing or differs from what this script generates.');
    process.exit(1);
  }
  console.log(`Self-check passed and the file on disk is current (${counts}).`);
} else {
  writeFileSync(OUT, text);
  console.log(`Self-check passed. Wrote ${OUT} (${counts}).`);
}
