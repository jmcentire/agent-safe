use ed25519_dalek::{SigningKey, Signer};
use serde::{Deserialize, Serialize};
use std::fmt::Write;
use std::collections::HashMap;

use crate::crypto::{sha256, sha256_hex, verify_ed25519};
use crate::evaluator::eval_policy;
use crate::parser::parse;
use crate::types::{CryptoCallbacks, Env, Node, SplError};

/// A signed Agent-Safe capability token.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Token {
    #[serde(default)]
    pub version: String,
    pub policy: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub merkle_root: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hash_chain_commitment: Option<String>,
    #[serde(default)]
    pub sealed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires: Option<String>,
    #[serde(default)]
    pub public_key: String,
    #[serde(default)]
    pub signature: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pop_key: Option<String>,
}

/// Options for minting a token.
#[derive(Default)]
pub struct MintOptions {
    pub merkle_root: Option<String>,
    pub hash_chain_commitment: Option<String>,
    pub sealed: bool,
    pub expires: Option<String>,
    pub pop_key: Option<String>,
}

/// Generate an Ed25519 keypair.
/// Returns (public_key_hex, private_key_hex).
pub fn generate_keypair() -> (String, String) {
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).expect("OS RNG failed");
    let signing_key = SigningKey::from_bytes(&seed);
    let verifying_key = signing_key.verifying_key();
    (
        hex::encode(verifying_key.as_bytes()),
        hex::encode(signing_key.as_bytes()),
    )
}

fn legacy_payload(
    policy: &str,
    merkle_root: &Option<String>,
    hash_chain_commitment: &Option<String>,
    sealed: bool,
    expires: &Option<String>,
) -> Vec<u8> {
    let fields = [
        policy.trim(),
        merkle_root.as_deref().unwrap_or(""),
        hash_chain_commitment.as_deref().unwrap_or(""),
        if sealed { "1" } else { "0" },
        expires.as_deref().unwrap_or(""),
    ];
    if fields.iter().any(|field| field.contains('\0')) {
        return Vec::new();
    }
    fields.join("\0").into_bytes()
}

fn valid_key(key: &str) -> bool {
    key.len() == 64 && key.bytes().all(|b| b.is_ascii_hexdigit())
}

/// The 0.3.0 signing payload. An empty buffer denotes invalid fields.
pub fn signing_payload(
    policy: &str,
    merkle_root: &Option<String>,
    hash_chain_commitment: &Option<String>,
    sealed: bool,
    expires: &Option<String>,
    pop_key: &Option<String>,
) -> Vec<u8> {
    let body = legacy_payload(policy, merkle_root, hash_chain_commitment, sealed, expires);
    let holder = pop_key.as_deref().unwrap_or("");
    if body.is_empty() || (!holder.is_empty() && !valid_key(holder)) {
        return Vec::new();
    }
    let mut payload = b"agent-safe-token\0".to_vec();
    payload.extend_from_slice(b"0.3.0\0");
    payload.extend_from_slice(&body);
    payload.push(0);
    payload.extend_from_slice(holder.as_bytes());
    payload
}

fn quote(out: &mut String, value: &str) {
    out.push('"');
    for c in value.chars() {
        match c {
            '"' | '\\' => {
                out.push('\\');
                out.push(c);
            }
            '\0'..='\x1f' => write!(out, "\\u{:04x}", c as u32).unwrap(),
            _ => out.push(c),
        }
    }
    out.push('"');
}

fn encode_node(out: &mut String, node: &Node) -> Result<(), SplError> {
    match node {
        Node::Nil => out.push_str("null"),
        Node::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Node::Str(s) => quote(out, s),
        Node::Number(n) if n.abs() <= 9007199254740991.0 && n.fract() == 0.0 => {
            out.push_str(&(*n as i64).to_string());
        }
        Node::List(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                encode_node(out, item)?;
            }
            out.push(']');
        }
        _ => return Err(SplError("request cannot be canonicalized".into())),
    }
    Ok(())
}

/// Serialize request keys in UTF-8 byte order, preserving array order.
pub fn canonical_request(req: &HashMap<String, Node>) -> Result<Vec<u8>, SplError> {
    let mut keys: Vec<_> = req.keys().collect();
    keys.sort_unstable();
    let mut out = String::from("{");
    for (i, key) in keys.into_iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        quote(&mut out, key);
        out.push(':');
        encode_node(&mut out, &req[key])?;
    }
    out.push('}');
    Ok(out.into_bytes())
}

fn proof_digest(payload: &[u8], req: &HashMap<String, Node>, challenge: &str) -> Result<Vec<u8>, SplError> {
    if challenge.is_empty() || challenge.contains('\0') {
        return Err(SplError("PoP binding requires challenge".into()));
    }
    let request = canonical_request(req)?;
    let text = [
        "agent-safe-pop", "0.3.0", &sha256_hex(payload), &sha256_hex(&request), challenge,
    ].join("\0");
    Ok(sha256(text.as_bytes()))
}

/// Mint a signed capability token.
pub fn mint(policy: &str, private_key_hex: &str, opts: MintOptions) -> Result<Token, SplError> {
    let seed_bytes = hex::decode(private_key_hex)
        .map_err(|e| SplError(format!("invalid private key hex: {e}")))?;
    let seed: [u8; 32] = seed_bytes
        .try_into()
        .map_err(|_| SplError("private key must be 32 bytes".to_string()))?;

    let signing_key = SigningKey::from_bytes(&seed);
    let verifying_key = signing_key.verifying_key();

    let payload = signing_payload(
        policy, &opts.merkle_root, &opts.hash_chain_commitment, opts.sealed, &opts.expires, &opts.pop_key,
    );
    if payload.is_empty() {
        return Err(SplError("invalid signature".into()));
    }
    let signature = signing_key.sign(&payload);

    Ok(Token {
        version: "0.3.0".to_string(),
        policy: policy.trim().to_string(),
        merkle_root: opts.merkle_root,
        hash_chain_commitment: opts.hash_chain_commitment,
        sealed: opts.sealed,
        expires: opts.expires,
        public_key: hex::encode(verifying_key.as_bytes()),
        signature: hex::encode(signature.to_bytes()),
        pop_key: opts.pop_key,
    })
}

/// Create a PoP presentation signature for a token.
pub fn create_presentation_signature(
    token: &Token,
    agent_private_key_hex: &str,
    req: &HashMap<String, Node>,
    challenge: &str,
) -> Result<String, SplError> {
    let seed_bytes = hex::decode(agent_private_key_hex)
        .map_err(|e| SplError(format!("invalid agent private key hex: {e}")))?;
    let seed: [u8; 32] = seed_bytes
        .try_into()
        .map_err(|_| SplError("agent private key must be 32 bytes".to_string()))?;

    let signing_key = SigningKey::from_bytes(&seed);
    let payload = signing_payload(
        &token.policy, &token.merkle_root, &token.hash_chain_commitment,
        token.sealed, &token.expires, &token.pop_key,
    );
    if payload.is_empty() {
        return Err(SplError("invalid signature".into()));
    }
    let sig = signing_key.sign(&proof_digest(&payload, req, challenge)?);
    Ok(hex::encode(sig.to_bytes()))
}

#[derive(Default)]
pub struct VerifyOptions {
    pub trusted_keys: Vec<String>,
    pub presentation_signature: Option<String>,
    pub challenge: Option<String>,
    pub allow_legacy_bearer: bool,
}

/// Result of token verification.
pub struct VerifyTokenResult {
    pub allow: bool,
    pub sealed: bool,
    pub error: Option<String>,
}

/// Verify a token's signature and evaluate its policy.
pub fn verify_token(
    token: &Token,
    req: HashMap<String, Node>,
    vars: HashMap<String, Node>,
    opts: &VerifyOptions,
) -> VerifyTokenResult {
    let refuse = |error: &str| VerifyTokenResult {
        allow: false,
        sealed: token.sealed,
        error: Some(error.to_owned()),
    };
    if opts.trusted_keys.is_empty() {
        return refuse("no trusted keys");
    }
    let holder = token.pop_key.as_deref().unwrap_or("");
    let legacy = match token.version.as_str() {
        "0.3.0" => false,
        "0.2.0" if !holder.is_empty() => return refuse("legacy token names a holder"),
        "0.2.0" if !opts.allow_legacy_bearer => return refuse("legacy token refused"),
        "0.2.0" => true,
        _ => return refuse("unsupported token version"),
    };
    let Some(issuer) = opts.trusted_keys.iter().find(|key| {
        valid_key(key) && key.eq_ignore_ascii_case(&token.public_key)
    }) else {
        return refuse("untrusted issuer key");
    };

    let payload = if legacy {
        legacy_payload(
            &token.policy, &token.merkle_root, &token.hash_chain_commitment,
            token.sealed, &token.expires,
        )
    } else {
        signing_payload(
            &token.policy, &token.merkle_root, &token.hash_chain_commitment,
            token.sealed, &token.expires, &token.pop_key,
        )
    };
    if payload.is_empty() || !verify_ed25519(&payload, &token.signature, issuer) {
        return refuse("invalid signature");
    }

    if !holder.is_empty() {
        let signature = opts.presentation_signature.as_deref().unwrap_or("");
        if signature.is_empty() {
            return refuse("PoP binding requires presentation signature");
        }
        let challenge = opts.challenge.as_deref().unwrap_or("");
        let digest = match proof_digest(&payload, &req, challenge) {
            Ok(bytes) => bytes,
            Err(e) => return refuse(&e.0),
        };
        if !verify_ed25519(&digest, signature, holder) {
            return refuse("invalid presentation signature");
        }
    }

    // Parse policy
    let ast = match parse(&token.policy) {
        Ok(ast) => ast,
        Err(e) => {
            return VerifyTokenResult {
                allow: false,
                sealed: token.sealed,
                error: Some(format!("parse error: {e}")),
            }
        }
    };

    // Evaluate
    let env = Env {
        req,
        vars,
        per_day_count: Box::new(|_, _| 0),
        crypto: CryptoCallbacks::default(),
        max_gas: 10_000,
        sealed: false,
        strict: false,
    };

    match eval_policy(&ast, &env) {
        Ok(result) => VerifyTokenResult {
            allow: result.is_truthy(),
            sealed: token.sealed,
            error: None,
        },
        Err(e) => VerifyTokenResult {
            allow: false,
            sealed: token.sealed,
            error: Some(e.to_string()),
        },
    }
}
