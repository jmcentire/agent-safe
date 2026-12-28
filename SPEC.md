# SPL (Safe Policy Lisp) v0.1 Specification

SPL is a small, **total**, deterministic S-expression language used as a **portable policy IR** for AI agent capability tokens. It evaluates a request object plus cryptographic proofs to a boolean decision.

## Design Goals

1. **Totality** — every well-formed policy terminates. No unbounded recursion, no loops, no user-defined functions.
2. **Determinism** — same inputs always produce same output. No I/O, no randomness, no side effects.
3. **Portability** — single-file implementations in any language. No external dependencies.
4. **LLM readability** — S-expression syntax is unambiguous, easy for language models to generate and parse.
5. **Microsecond evaluation** — policy checks must not be a bottleneck.

## Grammar

```
program    := expr
expr       := atom | list
list       := '(' expr* ')'
atom       := boolean | number | string | symbol
boolean    := '#t' | '#f'
number     := '-'? [0-9]+ ('.' [0-9]+)?
string     := '"' char* '"'
symbol     := [a-zA-Z_?!.][a-zA-Z0-9_?!.-]*
char       := any UTF-8 character except unescaped '"'
```

Whitespace (space, tab, newline, carriage return) separates tokens. Parentheses and double quotes are self-delimiting.

## Data Types

| Type | Examples | Notes |
|------|----------|-------|
| Boolean | `#t`, `#f` | |
| Number | `42`, `-3.14`, `0` | IEEE 754 float64 |
| String | `"hello"`, `"K_ai"` | UTF-8, JSON-style escaping |
| List | `(a b c)` | Heterogeneous |
| Symbol | `req`, `allowed_recipients` | Resolved from environment |

## Evaluation Rules

- **Pure**: no side effects, no I/O, no network, no randomness.
- **No user-defined recursion**: only built-in combinators.
- **Gas metered**: implementations **must** enforce an instruction budget. Each `eval` call decrements the counter. When exhausted, evaluation halts with an error. Default budget: 10,000 operations.
- **Depth limited**: implementations **must** enforce a maximum nesting depth (default: 64) to prevent stack overflow.
- **Policy size limited**: implementations **should** enforce a maximum policy source size. Recommended default: 64 KB. This bounds parse time and memory allocation even before gas metering applies.
- **Short-circuit**: `and` stops at first falsy; `or` stops at first truthy.

## Required Built-ins (v0.1)

### Logical

| Built-in | Signature | Returns |
|----------|-----------|---------|
| `and` | `(and expr ...)` | `#t` if all args truthy, else `#f`. Short-circuits. |
| `or` | `(or expr ...)` | `#t` if any arg truthy, else `#f`. Short-circuits. |
| `not` | `(not expr)` | `#t` if arg falsy, else `#f` |

### Comparison

| Built-in | Signature | Returns |
|----------|-----------|---------|
| `=` | `(= a b)` | `#t` if values equal (type-aware: numbers compare as numbers, strings as strings; cross-type comparisons return `#f`) |
| `<=` | `(<= a b)` | `#t` if `a <= b` (numeric) |
| `<` | `(< a b)` | `#t` if `a < b` (numeric) |
| `>=` | `(>= a b)` | `#t` if `a >= b` (numeric) |
| `>` | `(> a b)` | `#t` if `a > b` (numeric) |

### Sets

| Built-in | Signature | Returns |
|----------|-----------|---------|
| `member` | `(member val list)` | `#t` if `val` is in `list` |
| `in` | `(in val list)` | Alias for `member` |
| `subset?` | `(subset? a b)` | `#t` if every element of list `a` is in list `b` |

### Accessors

| Built-in | Signature | Returns |
|----------|-----------|---------|
| `get` | `(get obj "field")` | Value of field in object, or nil |
| `tuple` | `(tuple expr ...)` | List of evaluated expressions |

### Time

| Built-in | Signature | Returns |
|----------|-----------|---------|
| `before` | `(before a b)` | `#t` if ISO 8601 string `a` sorts before `b` |

### Crypto Predicates (host-provided)

| Built-in | Signature | Notes |
|----------|-----------|-------|
| `dpop_ok?` | `(dpop_ok?)` | Proof-of-possession check |
| `merkle_ok?` | `(merkle_ok? tuple)` | Merkle set-membership proof |
| `vrf_ok?` | `(vrf_ok? day amount)` | Offline budget verification |
| `thresh_ok?` | `(thresh_ok?)` | Threshold co-signature check |

Crypto predicates are implemented by the host environment. Reference SDKs default to `false` (fail-closed). Callers **must** provide real implementations for any predicate used in a policy; omitting a callback means the predicate denies.

### Counters (host-provided)

| Built-in | Signature | Notes |
|----------|-----------|-------|
| `per-day-count` | `(per-day-count "action" day)` | Returns count of action on given day |

## Environment

The evaluator receives an environment containing:

- **`req`** — the request object (map of string keys to values)
- **`vars`** — host-provided variables (e.g., `allowed_recipients`, `now`)
- **Crypto functions** — implementations of `dpop_ok?`, `merkle_ok?`, `vrf_ok?`, `thresh_ok?`
- **Counter functions** — implementation of `per-day-count`

Symbols not matching built-in names are resolved from `vars`. Unresolved symbols evaluate to themselves (as string literals) by default.

### Strict Mode

When `strict` is enabled in the environment, unresolved symbols raise an error instead of falling through. This prevents silent authorization bypass from typos or missing variable bindings (e.g., `(= (get req "role") admin_role)` where `admin_role` is unbound would silently match a request containing `"role": "admin_role"`). Recommended for production deployments.

## Token Sealing

A sealed token cannot be further attenuated. The token envelope includes a `sealed` field:

- If `sealed` is `true`, any attempt to add further restrictions (new policy conjuncts, reduced Merkle root, lower hash-chain length) **must** be rejected by the verifier.
- If `sealed` is `false` or absent, the token may be attenuated before forwarding.
- Sealing is one-way: once set, it cannot be unset without re-signing.

Verifiers that receive a token claiming to be derived from a sealed parent **must** reject it. The expected pattern: an issuer signs a sealed token when the delegation chain is complete and no further narrowing is needed.

```json
{
  "policy": "(and ...)",
  "merkle_root": "0e9a...",
  "sealed": true,
  "pop_key": "a1b2...",
  "signature": "..."
}
```

## Signing Payload

Mint sets `version` to `"0.3.0"`. Encode the following eight fields as UTF-8 with one NUL byte between adjacent fields. The quotes and spacing around separators are illustrative.

```
"agent-safe-token" \0 "0.3.0" \0 policy \0 merkle_root \0 hash_chain_commitment \0 sealed_flag \0 expires \0 pop_key
```

Trim leading and trailing whitespace from the policy source. Preserve internal whitespace and comments. Encode `sealed_flag` as `"1"` when sealed and `"0"` otherwise. Use the exact strings for `merkle_root`, `hash_chain_commitment`, `expires` and `pop_key`, substituting an empty string for each absent field. For both versions, a token names a holder only when `pop_key` is a non-empty string. An absent, null or empty-string `pop_key` means the token is a bearer token. In 0.3.0 these three cases all encode an empty final field.

A holder's `pop_key` is a 32-byte Ed25519 public key in 64 hex characters. Preserve its hex case in the payload.

A NUL in any field makes minting fail and verification return `invalid signature`.

Only for verification of eligible legacy 0.2.0 bearer tokens, use the five-field payload with the same encoding rules.

```
policy \0 merkle_root \0 hash_chain_commitment \0 sealed_flag \0 expires
```

## Verifier API

The caller supplies the token, request, trusted issuer public keys and verification options. Stop at the first failed check in this order.

1. Refuse a missing or empty list of trusted keys with `no trusted keys`. There are no built-in keys.
2. Accept only versions `0.3.0` and `0.2.0`. A missing or unknown version yields `unsupported token version`. For 0.2.0, a non-empty string in `pop_key` yields `legacy token names a holder` regardless of options. For an absent, null or empty-string `pop_key`, return `legacy token refused` unless the caller explicitly enables legacy bearer verification (off by default).
3. Match the token's `public_key` to a trusted issuer key by decoded bytes, ignoring hex case. A missing or unmatched key yields `untrusted issuer key`.
4. Verify the issuer signature with the matched trusted key over the version-specific signing payload. Failure yields `invalid signature`. In C#, use the caller’s `Ed25519Verify` delegate when supplied. Otherwise use the built-in check if available. If neither is available, return `signature verification unavailable` at this step after completing steps 1–3. No build may allow a request without a verified issuer signature.
5. Check expiry and refuse expired tokens with `token expired`.
6. Verify any required [holder proof](#proof-of-possession-pop-binding) against this request and challenge. An admitted legacy token is always a bearer token.
7. Parse and evaluate the policy with the request, host variables, callbacks and gas budget.

On refusal, return a result with allow false and the exact error string. Java throws `SplException` with that message. Decoding errors, wrong key lengths, missing required fields and unavailable crypto must fail closed.

### SDK interfaces for token version 0.3.0

**Python** (`spl.token`, also exported from `spl`)
- `signing_payload(policy, merkle_root=None, hash_chain_commitment=None, sealed=False, expires=None, pop_key=None) -> bytes` (0.3.0 text)
- `canonical_request(req: dict) -> bytes` (raises `ValueError`)
- `mint(...)` unchanged signature; signs `pop_key`; version 0.3.0
- `create_presentation_signature(token, agent_private_key_hex, req, challenge) -> str`
- `verify_token(token, req, *, trusted_keys, vars=None, per_day_count=None, crypto=None, now=None, presentation_signature=None, challenge=None, allow_legacy_bearer=False)`; `trusted_keys` has no default

**TypeScript** (`token.ts`, available through the `agent-safe-spl/token` package export)
- `signingPayload(policy, merkleRoot?, hashChainCommitment?, sealed?, expires?, popKey?)`
- `canonicalRequest(req): Uint8Array` (throws)
- `createPresentationSignature(token, agentPrivateKeyHex, req, challenge): string`
- `verifyToken(token, req, options)`: `options.trustedKeys: string[]` (required in the type), `options.presentationSignature?`, `options.challenge?`, `options.allowLegacyBearer?`

**Go** (package `spl`)
- `SigningPayload(policy, merkleRoot, hashChainCommitment string, sealed bool, expires, popKey string) []byte`
- `CanonicalRequest(req map[string]any) ([]byte, error)`
- `CreatePresentationSignature(t *Token, agentPrivateKeyHex string, req map[string]any, challenge string) (string, error)`
- `VerifyTokenOptions` gains `TrustedKeys []string`, `Challenge string`, `AllowLegacyBearer bool`

**Rust** (crate root re-exports as today)
- `signing_payload(policy, merkle_root, hash_chain_commitment, sealed, expires, pop_key: &Option<String>) -> Vec<u8>`
- `canonical_request(req: &HashMap<String, Node>) -> Result<Vec<u8>, SplError>`
- `create_presentation_signature(token: &Token, agent_private_key_hex: &str, req: &HashMap<String, Node>, challenge: &str) -> Result<String, SplError>`
- `verify_token(token: &Token, req: HashMap<String, Node>, vars: HashMap<String, Node>, opts: &VerifyOptions) -> VerifyTokenResult`
- `VerifyOptions { trusted_keys: Vec<String>, presentation_signature: Option<String>, challenge: Option<String>, allow_legacy_bearer: bool }`, implements `Default`
- `verify_token_with_pop` is removed

**Java** (`io.agentsafe.spl.Token`)
- `signingPayload(policy, merkleRoot, hashChainCommitment, sealed, expires, popKey)`
- `canonicalRequest(Map<String, Node> req) -> byte[]` (throws `SplException`)
- `mint(policy, privateKeyHex, sealed, expires, popKey)` added
- `createPresentationSignature(Token t, String agentPrivateKeyHex, Map<String, Node> req, String challenge)`
- `verifyToken(Token t, Env env, Token.VerifyOptions opts)`; `VerifyOptions` has public fields `List<String> trustedKeys`, `String presentationSignature`, `String challenge`, `boolean allowLegacyBearer`. The two old `verifyToken` overloads are removed.

**C#** (`AgentSafe.Spl.Token`)
- `SigningPayload(policy, merkleRoot, hashChainCommitment, sealed_, expires, popKey)`
- `CanonicalRequest(Dictionary<string, Node> req) -> byte[]` (throws `SplException`)
- `VerifyToken(Token token, Env env, VerifyOptions options)`; `VerifyOptions` has `IReadOnlyList<string> TrustedKeys`, `string? PresentationSignature`, `string? Challenge`, `bool AllowLegacyBearer`, and `Func<byte[], byte[], byte[], bool>? Ed25519Verify` (default null).
- The delegate receives `(message, signature, publicKey)` and returns true for a valid Ed25519 signature. Use the same delegate for the issuer payload with the matched trusted key and the holder proof digest with the signed `pop_key`. The SDK must decode each signature to 64 bytes and each key to 32 bytes before calling it. A decode or length failure, a false result or an exception from the delegate yields `invalid signature` for the issuer or `invalid presentation signature` for the holder. The delegate is host configuration and requires no SDK package dependency.
- C# has no mint or proof creation today and gains none.

## Error Handling

Implementations must:
- Propagate all evaluation errors (never silently swallow)
- Return descriptive error messages for: unknown operators, type mismatches, gas exhaustion, depth overflow, parse failures
- Use safe type assertions (comma-ok in Go, type guards in TypeScript)
- Never panic on malformed input

## Example Policy

```lisp
(and
  (= (get req "actor_pub") "K_ai")
  (= (get req "action") "payments.create")
  (<= (get req "amount") 50)
  (member (get req "recipient") allowed_recipients)
  (= (get req "purpose") "giftcard")
  (<= (per-day-count "payments.create" (get req "day")) 1)
  (get req "device_attested")
  (dpop_ok?)
  (merkle_ok? (tuple (get req "actor_pub") (get req "action")
                     (get req "recipient") 50 "giftcard" (get req "day")))
  (vrf_ok? (get req "day") (get req "amount"))
)
```

Host variables like `allowed_recipients` are bound by the verifier environment, not embedded in the policy.

## Crypto Verification Requirements

### Token Signature Format

The issuer signs the complete [signing payload](#signing-payload) directly with Ed25519 (RFC 8032). The token carries the issuer's 32-byte public key in `public_key` and the 64-byte signature in `signature`, both hex-encoded. Only the caller's trusted keys establish issuer trust.

### Merkle Proof Format

Set membership proofs use SHA-256 binary Merkle trees.

- **Leaf hash**: `SHA-256(leaf_data_bytes)` where leaf data is UTF-8 encoded
- **Proof step**: `{ hash: hex, position: "left" | "right" }`
- **Verification**: Starting from the leaf hash, for each step concatenate `current || sibling` (if position is "right") or `sibling || current` (if "left"), then SHA-256 hash. Final hash must equal the committed root.

### Hash Chain (Offline Budget) Format

Offline budget receipts use iterated SHA-256 hash chains.

- **Chain construction**: `chain[0] = seed`, `chain[i] = SHA-256(chain[i-1])` for `i` in `1..n`
- **Commitment**: `chain[n]` (the endpoint), published when the token is minted
- **Receipt**: To prove usage at step `i`, reveal `chain[i]`
- **Verification**: Hash the revealed preimage `(n - i)` times; result must equal the commitment

### Merkle Witness Distribution

The Merkle proof system is designed so sensitive data (e.g., authorized email addresses) never appears in the token or policy text.

**Distribution model:**

1. **Grantor** builds a Merkle tree over canonical tuples at token-minting time.
2. The **root hash** is embedded in the token and signed as part of the envelope.
3. The grantor provides **witness paths** (leaf-to-root proof steps) to the agent alongside the token. These may be delivered in a separate channel or bundled with the token.
4. The **agent** carries the token + relevant witness path(s) when making a request.
5. The **verifier** checks the proof path against the committed root. No bulk leaf list is transmitted or stored at the verifier.

**Privacy property:** The verifier learns only that the presented tuple is a member of the committed set. It does not learn the other members. The token itself reveals nothing about the set contents -- only the root hash.

**Privacy-preserving membership:** For sensitive allowlists (e.g., email recipients), the policy uses `(merkle_ok? (tuple ...))` rather than `(member val recipients)`. The agent supplies the candidate value and proof; the verifier checks inclusion without ever seeing the full allowlist. This is the recommended pattern for any authorization set that constitutes PII or business-sensitive data.

### Proof-of-Possession (PoP) Binding

For a 0.3.0 token with a holder key, the holder signs a presentation for the exact token payload, request and verifier challenge. Bearer tokens ignore supplied presentation signatures and challenges and skip request canonicalization.

#### Canonical request bytes

Serialize the same request object passed to verification as UTF-8 JSON without formatting whitespace. Apply these rules recursively.

- Sort object members by key in Unicode code point order (equivalently UTF-8 byte order). Preserve array order.
- In quoted strings, escape `"` as `\"` and `\` as `\\`. Encode U+0000 through U+001F as `\u00xx` with lowercase hex digits. Write all other Unicode scalar values literally.
- Write `true`, `false` and `null` literally.
- Accept only integer values of magnitude at most 9007199254740991. Write plain decimal without fractions, exponents or plus signs. Encode negative zero as `0`. Both `100` and `100.0` encode as `100`.
- Reject all other values, including fractions, NaN, infinities, out-of-range integers, SPL symbols and lone surrogates. For holder-bound requests, send fractional amounts as integer minor units or strings.

Canonicalization failure makes proof creation fail and verification refuse with `request cannot be canonicalized`.

#### Presentation signature

The verifying host must issue an unpredictable challenge for each presentation and never accept it twice. The challenge must be a non-empty UTF-8 string without NUL. The library is stateless. One-time use is the verifying host's responsibility.

Join the five proof fields with single NUL bytes as UTF-8, using lowercase hex for both digests. Here `signed_text` is the issuer signing payload.

```
proof_text = "agent-safe-pop" \0 "0.3.0" \0 hex(SHA-256(signed_text)) \0 hex(SHA-256(canonical_request)) \0 challenge
presentation_signature = hex(Ed25519.sign(holder_private_key, SHA-256(proof_text)))
```

The verifier receives the presentation signature and the challenge the host issued. Stop at the first failure in this order.

1. A missing or empty presentation signature yields `PoP binding requires presentation signature`.
2. A missing, empty or NUL-containing challenge yields `PoP binding requires challenge`.
3. Canonicalize the request. Failure yields `request cannot be canonicalized`. Reconstruct the proof text on success.
4. Verify the presentation signature over SHA-256 of the proof text using the signed `pop_key`. Failure yields `invalid presentation signature`.

**Policy-level DPoP (advanced):**

The `dpop_ok?` predicate delegates to a host callback for more complex proof-of-possession protocols (e.g., RFC 9449 DPoP proofs over HTTP). Implementations should verify:

1. The DPoP proof JWT is signed by the agent's key
2. The `htm` and `htu` claims match the request method and URI
3. The `jti` claim has not been seen before (replay protection)

### Per-Service Key Derivation (HKDF)

Agents can derive service-specific Ed25519 keypairs from a single master key, providing **unlinkability**: different services see different public keys for the same agent.

**Derivation:**

```
seed = HKDF-SHA256(
    salt = "agent-safe-v1",
    ikm  = master_private_key,
    info = service_domain,
    len  = 32
)
keypair = Ed25519.from_seed(seed)
```

All SDKs expose `deriveServiceKey(masterKeyHex, serviceDomain) -> (publicKeyHex, privateKeyHex)`.

**Privacy property:** A verifier at service A cannot determine whether a token was issued by the same agent that presents tokens at service B. The derived public keys are cryptographically independent.

**HKDF implementation:** All SDKs implement HKDF-SHA256 (RFC 5869) using only HMAC-SHA256 from their standard library, maintaining the zero-external-dependency guarantee.

### Threshold Co-signatures

`thresh_ok?` verifies k-of-n co-signatures. The expected protocol:

1. Collect `n` Ed25519 signatures from designated co-signers
2. Verify each signature against its corresponding public key
3. Confirm that the count of valid signatures >= threshold `k`

This predicate remains an interface stub in v0.1. Implementations should provide it via the crypto callbacks.
