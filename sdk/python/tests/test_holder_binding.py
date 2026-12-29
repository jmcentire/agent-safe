"""Token format 0.3.0 (holder binding), tested against the shared vectors.

Every expected value comes from examples/crypto/holder_binding_vectors.json,
which is generated from the public contract independently of this SDK, or is
stated directly by the contract. Nothing here is recorded from SDK output.

Standard library only, so the file runs under ``python -m unittest`` and pytest.
One test method is generated per vector case, named after the case.
"""

import json
import math
import re
import unittest
from pathlib import Path

from spl.token import (
    canonical_request,
    create_presentation_signature,
    mint,
    signing_payload,
    verify_token,
)

VECTORS_PATH = (
    Path(__file__).resolve().parent.parent.parent.parent
    / "examples"
    / "crypto"
    / "holder_binding_vectors.json"
)
VECTORS = json.loads(VECTORS_PATH.read_text(encoding="utf-8"))
KEYS = VECTORS["keys"]


def _method_name(prefix, case_name):
    return "test_%s__%s" % (prefix, re.sub(r"[^0-9A-Za-z_]", "_", case_name))


def _add_cases(cls, prefix, cases, body):
    """Attach one test method per vector case to ``cls``."""
    for case in cases:
        def test(self, case=case):
            body(self, case)

        test.__doc__ = case.get("claim")
        name = _method_name(prefix, case["name"])
        assert not hasattr(cls, name), "duplicate vector case name: " + name
        setattr(cls, name, test)


def _verify(case, token=None, **overrides):
    kwargs = {
        "trusted_keys": case["trusted_keys"],
        "now": case["now"],
        "presentation_signature": case["presentation_signature"],
        "challenge": case["challenge"],
        "allow_legacy_bearer": case["allow_legacy_bearer"],
    }
    kwargs.update(overrides)
    return verify_token(
        case["token"] if token is None else token,
        json.loads(case["request_json"]),
        **kwargs
    )


class SignedTextVectors(unittest.TestCase):
    """Contract section 2: the bytes the issuer signs."""


def _signed_text_body(self, case):
    got = signing_payload(
        case["policy"],
        merkle_root=case["merkle_root"],
        hash_chain_commitment=case["hash_chain_commitment"],
        sealed=case["sealed"],
        expires=case["expires"],
        pop_key=case["pop_key"],
    )
    self.assertEqual(bytes(got).hex(), case["expected_hex"])


_add_cases(SignedTextVectors, "signed_text", VECTORS["signed_text_cases"], _signed_text_body)


class CanonicalRequestVectors(unittest.TestCase):
    """Contract section 5: canonical request bytes."""

    def test_nan_cannot_be_canonicalized(self):
        with self.assertRaises(ValueError):
            canonical_request({"amount": math.nan})

    def test_positive_infinity_cannot_be_canonicalized(self):
        with self.assertRaises(ValueError):
            canonical_request({"amount": math.inf})

    def test_negative_infinity_cannot_be_canonicalized(self):
        with self.assertRaises(ValueError):
            canonical_request({"amount": -math.inf})

    def test_lone_surrogate_in_value_cannot_be_canonicalized(self):
        with self.assertRaises(ValueError):
            canonical_request({"payee": "Tallis \ud800 Freight"})

    def test_lone_surrogate_in_key_cannot_be_canonicalized(self):
        with self.assertRaises(ValueError):
            canonical_request({"pay\udc00ee": "Tallis Freight"})

    def test_value_outside_the_json_model_cannot_be_canonicalized(self):
        with self.assertRaises(ValueError):
            canonical_request({"payee": object()})

    def test_unsupported_value_at_depth_cannot_be_canonicalized(self):
        with self.assertRaises(ValueError):
            canonical_request({"items": [1, {"tags": {"a", "b"}}]})

    def test_integer_beyond_float_precision_is_over_the_limit(self):
        # Python keeps this integer exact; it is still above 9007199254740991.
        with self.assertRaises(ValueError):
            canonical_request({"amount": 9007199254740993})

    def test_whole_float_at_the_limit_is_written_as_an_integer(self):
        self.assertEqual(
            bytes(canonical_request({"n": 9007199254740991.0})),
            b'{"n":9007199254740991}',
        )


def _canonical_body(self, case):
    got = canonical_request(json.loads(case["request_json"]))
    self.assertEqual(bytes(got).hex(), case["expected_hex"])


def _canonical_rejection_body(self, case):
    with self.assertRaises(ValueError):
        canonical_request(json.loads(case["request_json"]))


_add_cases(CanonicalRequestVectors, "canonical", VECTORS["canonical_request_cases"], _canonical_body)
_add_cases(
    CanonicalRequestVectors,
    "rejects",
    VECTORS["canonical_request_rejections"],
    _canonical_rejection_body,
)


class ProofVectors(unittest.TestCase):
    """Contract section 6: the holder's presentation signature."""

    def test_proof_creation_fails_when_request_cannot_be_canonicalized(self):
        case = VECTORS["proof_cases"][0]
        req = json.loads(case["request_json"])
        req["amount"] = 12.5
        with self.assertRaises(ValueError):
            create_presentation_signature(
                case["token"], case["holder_seed_hex"], req, case["challenge"]
            )


def _proof_body(self, case):
    got = create_presentation_signature(
        case["token"],
        case["holder_seed_hex"],
        json.loads(case["request_json"]),
        case["challenge"],
    )
    self.assertEqual(got, case["expected_presentation_signature"])


def _round_trip_body(self, case):
    # Mint with the vector's issuer seed, prove with the holder seed, verify
    # with the issuer's public key as the only trusted key.
    expected_token = case["token"]
    req = json.loads(case["request_json"])
    token = mint(
        expected_token["policy"],
        case["issuer_seed_hex"],
        pop_key=expected_token["pop_key"],
    )
    self.assertEqual(token["version"], "0.3.0")
    self.assertEqual(token["pop_key"], expected_token["pop_key"])
    # Ed25519 is deterministic, so the issuer signature is fixed by the contract.
    self.assertEqual(token["signature"], expected_token["signature"])
    proof = create_presentation_signature(
        token, case["holder_seed_hex"], req, case["challenge"]
    )
    self.assertEqual(proof, case["expected_presentation_signature"])
    result = verify_token(
        token,
        req,
        trusted_keys=[expected_token["public_key"]],
        now="2026-06-15T12:00:00Z",
        presentation_signature=proof,
        challenge=case["challenge"],
    )
    self.assertIs(result["allow"], True)
    self.assertIsNone(result.get("error"))


_add_cases(ProofVectors, "proof", VECTORS["proof_cases"], _proof_body)
_add_cases(ProofVectors, "mint_prove_verify", VECTORS["proof_cases"], _round_trip_body)


class VerificationVectors(unittest.TestCase):
    """Contract sections 1, 3, 4, 6 and 7: whole tokens and their outcomes."""


def _verification_body(self, case):
    result = _verify(case)
    self.assertIs(result["allow"], case["expected"]["allow"])
    # A policy denial carries no error; a refusal carries exactly the contract string.
    self.assertEqual(result.get("error"), case["expected"]["error"])


_add_cases(VerificationVectors, "verify", VECTORS["verification_cases"], _verification_body)


class MintAndVerifyApi(unittest.TestCase):
    """Behaviour the contract states that a vector file cannot carry."""

    POLICY = '(and (= (get req "action") "payments.create") (<= (get req "amount") 5000))'
    REQ = {"action": "payments.create", "amount": 1250}
    NOW = "2026-06-15T12:00:00Z"

    def test_trusted_keys_has_no_default(self):
        # Hole 2: a verifier that is told nothing must not fall back to the
        # token's own public_key.
        token = mint(self.POLICY, KEYS["issuer_primary"]["seed_hex"])
        with self.assertRaises(TypeError):
            verify_token(token, dict(self.REQ), now=self.NOW)

    def test_mint_bearer_token_is_version_0_3_0_and_verifies(self):
        issuer = KEYS["issuer_primary"]
        token = mint(self.POLICY, issuer["seed_hex"])
        self.assertEqual(token["version"], "0.3.0")
        self.assertIsNone(token.get("pop_key"))
        result = verify_token(
            token, dict(self.REQ), trusted_keys=[issuer["public_key_hex"]], now=self.NOW
        )
        self.assertIs(result["allow"], True)

    def test_minted_token_is_refused_by_a_verifier_trusting_another_issuer(self):
        token = mint(self.POLICY, KEYS["issuer_untrusted"]["seed_hex"])
        result = verify_token(
            token,
            dict(self.REQ),
            trusted_keys=[KEYS["issuer_primary"]["public_key_hex"]],
            now=self.NOW,
        )
        self.assertIs(result["allow"], False)
        self.assertEqual(result.get("error"), "untrusted issuer key")

    def test_mint_fails_when_policy_contains_nul(self):
        with self.assertRaises(ValueError):
            mint(self.POLICY + "\x00(or)", KEYS["issuer_primary"]["seed_hex"])

    def test_mint_fails_when_pop_key_contains_nul(self):
        with self.assertRaises(ValueError):
            mint(
                self.POLICY,
                KEYS["issuer_primary"]["seed_hex"],
                pop_key=KEYS["holder"]["public_key_hex"][:-1] + "\x00",
            )

    def test_mint_fails_when_expires_contains_nul(self):
        with self.assertRaises(ValueError):
            mint(
                self.POLICY,
                KEYS["issuer_primary"]["seed_hex"],
                expires="2099-01-01T00:00:00Z\x00",
            )

    def test_mint_fails_when_merkle_root_contains_nul(self):
        with self.assertRaises(ValueError):
            mint(self.POLICY, KEYS["issuer_primary"]["seed_hex"], merkle_root="ab\x00cd")

    def test_holder_bound_token_refuses_nan_in_request(self):
        case = next(c for c in VECTORS["verification_cases"] if c["name"] == "holder_valid")
        req = json.loads(case["request_json"])
        req["weight"] = math.nan
        result = verify_token(
            case["token"],
            req,
            trusted_keys=case["trusted_keys"],
            now=case["now"],
            presentation_signature=case["presentation_signature"],
            challenge=case["challenge"],
        )
        self.assertIs(result["allow"], False)
        self.assertEqual(result.get("error"), "request cannot be canonicalized")


if __name__ == "__main__":
    unittest.main()
