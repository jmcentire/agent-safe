//! Token format 0.3.0 (holder binding), tested against the shared vectors.
//!
//! Every expected value comes from examples/crypto/holder_binding_vectors.json,
//! which is generated from the public contract independently of this SDK, or is
//! stated directly by the contract. Nothing here is recorded from SDK output.
//!
//! Requests here are maps of SPL nodes, which have no map variant, so vector
//! cases whose request has an object below the top level (`node_model: false`)
//! cannot be expressed and are left to the SDKs with JSON-shaped requests.
//! Each test reports how many cases it ran.

use std::collections::HashMap;
use std::fs;

use serde_json::Value;

use agent_safe_spl::token::{
    canonical_request, create_presentation_signature, mint, signing_payload, verify_token,
    MintOptions, Token, VerifyOptions, VerifyTokenResult,
};
use agent_safe_spl::types::Node;

const POLICY: &str =
    r#"(and (= (get req "action") "payments.create") (<= (get req "amount") 5000))"#;

fn vectors() -> Value {
    let text = fs::read_to_string("../../examples/crypto/holder_binding_vectors.json")
        .expect("read holder binding vectors");
    serde_json::from_str(&text).expect("parse holder binding vectors")
}

fn cases<'a>(v: &'a Value, list: &str) -> &'a Vec<Value> {
    let cases = v[list].as_array().unwrap_or_else(|| panic!("{list} missing"));
    assert!(!cases.is_empty(), "{list} is empty");
    cases
}

fn name(case: &Value) -> &str {
    case["name"].as_str().expect("case name")
}

fn opt_string(v: &Value) -> Option<String> {
    v.as_str().map(str::to_string)
}

fn to_node(v: &Value) -> Node {
    match v {
        Value::Null => Node::Nil,
        Value::Bool(b) => Node::Bool(*b),
        Value::Number(n) => Node::Number(n.as_f64().expect("number as f64")),
        Value::String(s) => Node::Str(s.clone()),
        Value::Array(items) => Node::List(items.iter().map(to_node).collect()),
        Value::Object(_) => panic!("a nested object cannot be expressed as an SPL node"),
    }
}

fn request(case: &Value) -> HashMap<String, Node> {
    let text = case["request_json"].as_str().expect("request_json");
    let parsed: Value = serde_json::from_str(text).expect("parse request_json");
    parsed
        .as_object()
        .expect("request is an object")
        .iter()
        .map(|(k, v)| (k.clone(), to_node(v)))
        .collect()
}

/// Builds a token from its JSON with the SDK's own deserialization. A typed
/// token cannot lack `version` or `public_key`, so a vector token missing one
/// of them is given that member as an empty string.
fn token(v: &Value) -> Token {
    let mut v = v.clone();
    let members = v.as_object_mut().expect("token is an object");
    for required in ["version", "public_key"] {
        members.entry(required).or_insert_with(|| Value::String(String::new()));
    }
    serde_json::from_value(v).expect("deserialize token")
}

fn options(case: &Value) -> VerifyOptions {
    VerifyOptions {
        // A null list in the vector file becomes an empty list: Rust has no
        // way to supply no list at all.
        trusted_keys: case["trusted_keys"]
            .as_array()
            .map(|keys| keys.iter().map(|k| k.as_str().unwrap().to_string()).collect())
            .unwrap_or_default(),
        presentation_signature: opt_string(&case["presentation_signature"]),
        challenge: opt_string(&case["challenge"]),
        allow_legacy_bearer: case["allow_legacy_bearer"].as_bool().expect("allow_legacy_bearer"),
        ..Default::default()
    }
}

fn find_case<'a>(v: &'a Value, wanted: &str) -> &'a Value {
    cases(v, "verification_cases")
        .iter()
        .find(|c| name(c) == wanted)
        .unwrap_or_else(|| panic!("vector case {wanted} not found"))
}

fn outcome(r: &VerifyTokenResult) -> String {
    format!("allow={} error={:?}", r.allow, r.error)
}

fn report(what: &str, ran: usize, failures: Vec<String>) {
    assert!(ran > 0, "{what}: no case ran");
    assert!(
        failures.is_empty(),
        "{what}: {} of {ran} cases failed:\n{}",
        failures.len(),
        failures.join("\n")
    );
    println!("{what}: {ran} cases");
}

fn payment_request() -> HashMap<String, Node> {
    let mut req = HashMap::new();
    req.insert("action".to_string(), Node::Str("payments.create".into()));
    req.insert("amount".to_string(), Node::Number(1250.0));
    req
}

// --- Contract section 2: the bytes the issuer signs.

#[test]
fn signed_text_matches_vectors() {
    let v = vectors();
    let mut failures = Vec::new();
    let list = cases(&v, "signed_text_cases");
    for c in list {
        let got = signing_payload(
            c["policy"].as_str().unwrap(),
            &opt_string(&c["merkle_root"]),
            &opt_string(&c["hash_chain_commitment"]),
            c["sealed"].as_bool().unwrap(),
            &opt_string(&c["expires"]),
            &opt_string(&c["pop_key"]),
        );
        let want = c["expected_hex"].as_str().unwrap();
        if hex::encode(&got) != want {
            failures.push(format!("{}: got {} want {}", name(c), hex::encode(&got), want));
        }
    }
    report("signed text", list.len(), failures);
}

// --- Contract section 5: canonical request bytes.

#[test]
fn canonical_request_matches_vectors() {
    let v = vectors();
    let mut failures = Vec::new();
    let mut ran = 0;
    for c in cases(&v, "canonical_request_cases") {
        if !c["node_model"].as_bool().unwrap() {
            continue;
        }
        ran += 1;
        let want = c["expected_hex"].as_str().unwrap();
        match canonical_request(&request(c)) {
            Ok(got) if hex::encode(&got) == want => {}
            Ok(got) => failures.push(format!(
                "{}: got {:?} want {:?}",
                name(c),
                String::from_utf8_lossy(&got),
                c["expected_utf8"].as_str().unwrap()
            )),
            Err(e) => failures.push(format!("{}: unexpected error {}", name(c), e)),
        }
    }
    report("canonical request", ran, failures);
}

#[test]
fn canonical_request_rejects_vectors() {
    let v = vectors();
    let mut failures = Vec::new();
    let mut ran = 0;
    for c in cases(&v, "canonical_request_rejections") {
        if !c["node_model"].as_bool().unwrap() {
            continue;
        }
        ran += 1;
        if let Ok(got) = canonical_request(&request(c)) {
            failures.push(format!(
                "{}: expected an error, got {:?}",
                name(c),
                String::from_utf8_lossy(&got)
            ));
        }
    }
    report("canonical request rejections", ran, failures);
}

fn single(key: &str, value: Node) -> HashMap<String, Node> {
    let mut req = HashMap::new();
    req.insert(key.to_string(), value);
    req
}

#[test]
fn canonical_request_rejects_nan() {
    assert!(canonical_request(&single("amount", Node::Number(f64::NAN))).is_err());
}

#[test]
fn canonical_request_rejects_positive_infinity() {
    assert!(canonical_request(&single("amount", Node::Number(f64::INFINITY))).is_err());
}

#[test]
fn canonical_request_rejects_negative_infinity() {
    assert!(canonical_request(&single("amount", Node::Number(f64::NEG_INFINITY))).is_err());
}

#[test]
fn canonical_request_rejects_symbol() {
    assert!(canonical_request(&single("payee", Node::Symbol("tallis".into()))).is_err());
}

#[test]
fn canonical_request_rejects_symbol_inside_list() {
    let req = single(
        "items",
        Node::List(vec![Node::Number(1.0), Node::List(vec![Node::Symbol("tallis".into())])]),
    );
    assert!(canonical_request(&req).is_err());
}

#[test]
fn canonical_request_writes_negative_zero_as_zero() {
    let got = canonical_request(&single("n", Node::Number(-0.0))).expect("canonical request");
    assert_eq!(String::from_utf8(got).unwrap(), r#"{"n":0}"#);
}

#[test]
fn canonical_request_writes_nil_and_booleans_as_json_literals() {
    let mut req = HashMap::new();
    req.insert("n".to_string(), Node::Nil);
    req.insert("t".to_string(), Node::Bool(true));
    req.insert("f".to_string(), Node::Bool(false));
    let got = canonical_request(&req).expect("canonical request");
    assert_eq!(String::from_utf8(got).unwrap(), r#"{"f":false,"n":null,"t":true}"#);
}

// --- Contract section 6: the holder's presentation signature.

#[test]
fn presentation_signature_matches_vectors() {
    let v = vectors();
    let mut failures = Vec::new();
    let mut ran = 0;
    for c in cases(&v, "proof_cases") {
        if !c["node_model"].as_bool().unwrap() {
            continue;
        }
        ran += 1;
        let want = c["expected_presentation_signature"].as_str().unwrap();
        match create_presentation_signature(
            &token(&c["token"]),
            c["holder_seed_hex"].as_str().unwrap(),
            &request(c),
            c["challenge"].as_str().unwrap(),
        ) {
            Ok(got) if got == want => {}
            Ok(got) => failures.push(format!("{}: got {} want {}", name(c), got, want)),
            Err(e) => failures.push(format!("{}: unexpected error {}", name(c), e)),
        }
    }
    report("presentation signature", ran, failures);
}

#[test]
fn proof_creation_fails_when_request_cannot_be_canonicalized() {
    let v = vectors();
    let c = &cases(&v, "proof_cases")[0];
    let mut req = request(c);
    req.insert("amount".to_string(), Node::Number(12.5));
    let got = create_presentation_signature(
        &token(&c["token"]),
        c["holder_seed_hex"].as_str().unwrap(),
        &req,
        c["challenge"].as_str().unwrap(),
    );
    assert!(got.is_err(), "expected an error, got {:?}", got.ok());
}

// --- Mint with the vector's issuer seed, prove with the holder seed, verify
// --- with the issuer's public key as the only trusted key.

#[test]
fn mint_prove_verify_round_trip_matches_vectors() {
    let v = vectors();
    let mut failures = Vec::new();
    let mut ran = 0;
    for c in cases(&v, "proof_cases") {
        if !c["node_model"].as_bool().unwrap() {
            continue;
        }
        ran += 1;
        let want = token(&c["token"]);
        let minted = mint(
            &want.policy,
            c["issuer_seed_hex"].as_str().unwrap(),
            MintOptions { pop_key: want.pop_key.clone(), ..Default::default() },
        );
        let minted = match minted {
            Ok(t) => t,
            Err(e) => {
                failures.push(format!("{}: mint failed: {}", name(c), e));
                continue;
            }
        };
        if minted.version != "0.3.0" {
            failures.push(format!("{}: minted version {}", name(c), minted.version));
        }
        if minted.pop_key != want.pop_key {
            failures.push(format!("{}: minted pop_key {:?}", name(c), minted.pop_key));
        }
        // Ed25519 is deterministic, so the issuer signature is fixed by the contract.
        if minted.signature != want.signature {
            failures.push(format!("{}: minted signature {}", name(c), minted.signature));
        }
        let challenge = c["challenge"].as_str().unwrap();
        let proof = match create_presentation_signature(
            &minted,
            c["holder_seed_hex"].as_str().unwrap(),
            &request(c),
            challenge,
        ) {
            Ok(p) => p,
            Err(e) => {
                failures.push(format!("{}: proof failed: {}", name(c), e));
                continue;
            }
        };
        if proof != c["expected_presentation_signature"].as_str().unwrap() {
            failures.push(format!("{}: proof {}", name(c), proof));
        }
        let opts = VerifyOptions {
            trusted_keys: vec![want.public_key.clone()],
            presentation_signature: Some(proof),
            challenge: Some(challenge.to_string()),
            ..Default::default()
        };
        let result = verify_token(&minted, request(c), HashMap::new(), &opts);
        if !result.allow || result.error.is_some() {
            failures.push(format!("{}: verify gave {}", name(c), outcome(&result)));
        }
    }
    report("mint, prove, verify", ran, failures);
}

#[test]
fn minted_bearer_token_is_version_0_3_0_and_verifies() {
    let v = vectors();
    let issuer = &v["keys"]["issuer_primary"];
    let minted = mint(POLICY, issuer["seed_hex"].as_str().unwrap(), MintOptions::default())
        .expect("mint");
    assert_eq!(minted.version, "0.3.0");
    assert_eq!(minted.pop_key, None);
    let opts = VerifyOptions {
        trusted_keys: vec![issuer["public_key_hex"].as_str().unwrap().to_string()],
        ..Default::default()
    };
    let result = verify_token(&minted, payment_request(), HashMap::new(), &opts);
    assert!(result.allow, "{}", outcome(&result));
    assert_eq!(result.error, None);
}

#[test]
fn minted_token_is_refused_by_a_verifier_trusting_another_issuer() {
    let v = vectors();
    let minted = mint(
        POLICY,
        v["keys"]["issuer_untrusted"]["seed_hex"].as_str().unwrap(),
        MintOptions::default(),
    )
    .expect("mint");
    let opts = VerifyOptions {
        trusted_keys: vec![v["keys"]["issuer_primary"]["public_key_hex"]
            .as_str()
            .unwrap()
            .to_string()],
        ..Default::default()
    };
    let result = verify_token(&minted, payment_request(), HashMap::new(), &opts);
    assert!(!result.allow);
    assert_eq!(result.error.as_deref(), Some("untrusted issuer key"));
}

#[test]
fn mint_fails_when_a_signed_field_contains_nul() {
    let v = vectors();
    let seed = v["keys"]["issuer_primary"]["seed_hex"].as_str().unwrap();
    let holder = v["keys"]["holder"]["public_key_hex"].as_str().unwrap();
    let nul_policy = format!("{POLICY}\0(or)");
    let attempts: Vec<(&str, &str, MintOptions)> = vec![
        ("policy", nul_policy.as_str(), MintOptions::default()),
        (
            "pop_key",
            POLICY,
            MintOptions {
                pop_key: Some(format!("{}\0", &holder[..holder.len() - 1])),
                ..Default::default()
            },
        ),
        (
            "expires",
            POLICY,
            MintOptions {
                expires: Some("2099-01-01T00:00:00Z\0".to_string()),
                ..Default::default()
            },
        ),
        (
            "merkle_root",
            POLICY,
            MintOptions { merkle_root: Some("ab\0cd".to_string()), ..Default::default() },
        ),
        (
            "hash_chain_commitment",
            POLICY,
            MintOptions {
                hash_chain_commitment: Some("ab\0cd".to_string()),
                ..Default::default()
            },
        ),
    ];
    let mut failures = Vec::new();
    let ran = attempts.len();
    for (field, policy, opts) in attempts {
        if mint(policy, seed, opts).is_ok() {
            failures.push(format!("NUL in {field}: mint succeeded"));
        }
    }
    report("mint with NUL", ran, failures);
}

// --- Contract sections 1, 3, 4, 6 and 7: whole tokens and their outcomes.

#[test]
fn verification_matches_vectors() {
    let v = vectors();
    let mut failures = Vec::new();
    let mut ran = 0;
    for c in cases(&v, "verification_cases") {
        if !request_is_flat(c) {
            continue;
        }
        ran += 1;
        let result = verify_token(&token(&c["token"]), request(c), HashMap::new(), &options(c));
        let want_allow = c["expected"]["allow"].as_bool().unwrap();
        // A policy denial carries no error; a refusal carries exactly the contract string.
        let want_error = opt_string(&c["expected"]["error"]);
        if result.allow != want_allow || result.error != want_error {
            failures.push(format!(
                "{}: got {} want allow={} error={:?}",
                name(c),
                outcome(&result),
                want_allow,
                want_error
            ));
        }
    }
    // Every verification request in the vector file is flat, so none is skipped.
    assert_eq!(ran, cases(&v, "verification_cases").len());
    report("verification", ran, failures);
}

fn request_is_flat(case: &Value) -> bool {
    fn has_object(v: &Value) -> bool {
        match v {
            Value::Object(_) => true,
            Value::Array(items) => items.iter().any(has_object),
            _ => false,
        }
    }
    let parsed: Value =
        serde_json::from_str(case["request_json"].as_str().unwrap()).expect("parse request_json");
    !parsed.as_object().unwrap().values().any(has_object)
}

#[test]
fn default_options_refuse_with_no_trusted_keys() {
    // Hole 2: a verifier that is told nothing must not fall back to the
    // token's own public_key.
    let v = vectors();
    let c = find_case(&v, "bearer_valid");
    let result =
        verify_token(&token(&c["token"]), request(c), HashMap::new(), &VerifyOptions::default());
    assert!(!result.allow);
    assert_eq!(result.error.as_deref(), Some("no trusted keys"));
}

#[test]
fn holder_bound_token_refuses_nan_in_request() {
    let v = vectors();
    let c = find_case(&v, "holder_valid");
    let mut req = request(c);
    req.insert("weight".to_string(), Node::Number(f64::NAN));
    let result = verify_token(&token(&c["token"]), req, HashMap::new(), &options(c));
    assert!(!result.allow);
    assert_eq!(result.error.as_deref(), Some("request cannot be canonicalized"));
}

#[test]
fn holder_bound_token_refuses_symbol_in_request() {
    let v = vectors();
    let c = find_case(&v, "holder_valid");
    let mut req = request(c);
    req.insert("note".to_string(), Node::Symbol("urgent".into()));
    let result = verify_token(&token(&c["token"]), req, HashMap::new(), &options(c));
    assert!(!result.allow);
    assert_eq!(result.error.as_deref(), Some("request cannot be canonicalized"));
}
