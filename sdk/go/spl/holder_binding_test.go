package spl

// Token format 0.3.0 (holder binding), tested against the shared vectors.
//
// Every expected value comes from examples/crypto/holder_binding_vectors.json,
// which is generated from the public contract independently of this SDK, or is
// stated directly by the contract. Nothing here is recorded from SDK output.

import (
	"encoding/hex"
	"encoding/json"
	"math"
	"os"
	"testing"
)

type hbKey struct {
	SeedHex      string `json:"seed_hex"`
	PublicKeyHex string `json:"public_key_hex"`
}

type hbSignedTextCase struct {
	Name                string  `json:"name"`
	Policy              string  `json:"policy"`
	MerkleRoot          *string `json:"merkle_root"`
	HashChainCommitment *string `json:"hash_chain_commitment"`
	Sealed              bool    `json:"sealed"`
	Expires             *string `json:"expires"`
	PopKey              *string `json:"pop_key"`
	ExpectedHex         string  `json:"expected_hex"`
}

type hbCanonicalCase struct {
	Name        string `json:"name"`
	RequestJSON string `json:"request_json"`
	ExpectedHex string `json:"expected_hex"`
}

type hbProofCase struct {
	Name                          string          `json:"name"`
	IssuerSeedHex                 string          `json:"issuer_seed_hex"`
	HolderSeedHex                 string          `json:"holder_seed_hex"`
	Token                         json.RawMessage `json:"token"`
	RequestJSON                   string          `json:"request_json"`
	Challenge                     string          `json:"challenge"`
	ExpectedPresentationSignature string          `json:"expected_presentation_signature"`
}

type hbExpected struct {
	Allow bool    `json:"allow"`
	Error *string `json:"error"`
}

type hbVerificationCase struct {
	Name                  string          `json:"name"`
	Token                 json.RawMessage `json:"token"`
	RequestJSON           string          `json:"request_json"`
	TrustedKeys           []string        `json:"trusted_keys"`
	PresentationSignature *string         `json:"presentation_signature"`
	Challenge             *string         `json:"challenge"`
	AllowLegacyBearer     bool            `json:"allow_legacy_bearer"`
	Now                   string          `json:"now"`
	Expected              hbExpected      `json:"expected"`
}

type hbVectors struct {
	Keys                       map[string]hbKey     `json:"keys"`
	SignedTextCases            []hbSignedTextCase   `json:"signed_text_cases"`
	CanonicalRequestCases      []hbCanonicalCase    `json:"canonical_request_cases"`
	CanonicalRequestRejections []hbCanonicalCase    `json:"canonical_request_rejections"`
	ProofCases                 []hbProofCase        `json:"proof_cases"`
	VerificationCases          []hbVerificationCase `json:"verification_cases"`
}

const (
	hbPolicy = `(and (= (get req "action") "payments.create") (<= (get req "amount") 5000))`
	hbNow    = "2026-06-15T12:00:00Z"
)

func hbLoad(t *testing.T) hbVectors {
	t.Helper()
	data, err := os.ReadFile("../../../examples/crypto/holder_binding_vectors.json")
	if err != nil {
		t.Fatalf("read holder binding vectors: %v", err)
	}
	var v hbVectors
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatalf("parse holder binding vectors: %v", err)
	}
	if len(v.SignedTextCases) == 0 || len(v.CanonicalRequestCases) == 0 ||
		len(v.CanonicalRequestRejections) == 0 || len(v.ProofCases) == 0 || len(v.VerificationCases) == 0 {
		t.Fatal("holder binding vectors: a case list is empty")
	}
	return v
}

func hbStr(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

func hbRequest(t *testing.T, requestJSON string) map[string]any {
	t.Helper()
	var req map[string]any
	if err := json.Unmarshal([]byte(requestJSON), &req); err != nil {
		t.Fatalf("parse request: %v", err)
	}
	return req
}

func hbToken(t *testing.T, raw json.RawMessage) *Token {
	t.Helper()
	var tok Token
	if err := json.Unmarshal(raw, &tok); err != nil {
		t.Fatalf("parse token: %v", err)
	}
	return &tok
}

func hbFindCase(t *testing.T, v hbVectors, name string) hbVerificationCase {
	t.Helper()
	for _, c := range v.VerificationCases {
		if c.Name == name {
			return c
		}
	}
	t.Fatalf("vector case %s not found", name)
	return hbVerificationCase{}
}

func hbOptions(c hbVerificationCase) VerifyTokenOptions {
	return VerifyTokenOptions{
		// A null list in the vector file stays a nil slice: no list supplied.
		TrustedKeys:           c.TrustedKeys,
		PresentationSignature: hbStr(c.PresentationSignature),
		Challenge:             hbStr(c.Challenge),
		AllowLegacyBearer:     c.AllowLegacyBearer,
		Now:                   c.Now,
	}
}

// Contract section 2: the bytes the issuer signs.
func TestHolderBindingSignedText(t *testing.T) {
	v := hbLoad(t)
	for _, c := range v.SignedTextCases {
		t.Run(c.Name, func(t *testing.T) {
			got := SigningPayload(c.Policy, hbStr(c.MerkleRoot), hbStr(c.HashChainCommitment), c.Sealed, hbStr(c.Expires), hbStr(c.PopKey))
			if hex.EncodeToString(got) != c.ExpectedHex {
				t.Fatalf("signed text\n got %s\nwant %s", hex.EncodeToString(got), c.ExpectedHex)
			}
		})
	}
}

// Contract section 5: canonical request bytes.
func TestHolderBindingCanonicalRequest(t *testing.T) {
	v := hbLoad(t)
	for _, c := range v.CanonicalRequestCases {
		t.Run(c.Name, func(t *testing.T) {
			got, err := CanonicalRequest(hbRequest(t, c.RequestJSON))
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if hex.EncodeToString(got) != c.ExpectedHex {
				t.Fatalf("canonical request %q\n got %s\nwant %s", string(got), hex.EncodeToString(got), c.ExpectedHex)
			}
		})
	}
}

func TestHolderBindingCanonicalRequestRejections(t *testing.T) {
	v := hbLoad(t)
	for _, c := range v.CanonicalRequestRejections {
		t.Run(c.Name, func(t *testing.T) {
			got, err := CanonicalRequest(hbRequest(t, c.RequestJSON))
			if err == nil {
				t.Fatalf("expected an error, got bytes %q", string(got))
			}
		})
	}
}

func TestHolderBindingCanonicalRequestRejectsNonJSONValues(t *testing.T) {
	cases := map[string]map[string]any{
		"nan":                 {"amount": math.NaN()},
		"positive_infinity":   {"amount": math.Inf(1)},
		"negative_infinity":   {"amount": math.Inf(-1)},
		"nan_at_depth":        {"items": []any{1.0, map[string]any{"weight": math.NaN()}}},
		"unsupported_channel": {"payee": make(chan int)},
	}
	for name, req := range cases {
		t.Run(name, func(t *testing.T) {
			got, err := CanonicalRequest(req)
			if err == nil {
				t.Fatalf("expected an error, got bytes %q", string(got))
			}
		})
	}
}

// Contract section 6: the holder's presentation signature.
func TestHolderBindingProof(t *testing.T) {
	v := hbLoad(t)
	for _, c := range v.ProofCases {
		t.Run(c.Name, func(t *testing.T) {
			got, err := CreatePresentationSignature(hbToken(t, c.Token), c.HolderSeedHex, hbRequest(t, c.RequestJSON), c.Challenge)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != c.ExpectedPresentationSignature {
				t.Fatalf("presentation signature\n got %s\nwant %s", got, c.ExpectedPresentationSignature)
			}
		})
	}
}

func TestHolderBindingProofFailsWhenRequestCannotBeCanonicalized(t *testing.T) {
	v := hbLoad(t)
	c := v.ProofCases[0]
	req := hbRequest(t, c.RequestJSON)
	req["amount"] = 12.5
	got, err := CreatePresentationSignature(hbToken(t, c.Token), c.HolderSeedHex, req, c.Challenge)
	if err == nil {
		t.Fatalf("expected an error, got signature %q", got)
	}
}

// Mint with the vector's issuer seed, prove with the holder seed, verify with
// the issuer's public key as the only trusted key.
func TestHolderBindingMintProveVerify(t *testing.T) {
	v := hbLoad(t)
	for _, c := range v.ProofCases {
		t.Run(c.Name, func(t *testing.T) {
			want := hbToken(t, c.Token)
			req := hbRequest(t, c.RequestJSON)
			tok, err := Mint(want.Policy, c.IssuerSeedHex, MintOptions{PoPKey: want.PoPKey})
			if err != nil {
				t.Fatalf("mint: %v", err)
			}
			if tok.Version != "0.3.0" {
				t.Fatalf("minted version %q, want 0.3.0", tok.Version)
			}
			if tok.PoPKey != want.PoPKey {
				t.Fatalf("minted pop_key %q, want %q", tok.PoPKey, want.PoPKey)
			}
			// Ed25519 is deterministic, so the issuer signature is fixed by the contract.
			if tok.Signature != want.Signature {
				t.Fatalf("minted signature\n got %s\nwant %s", tok.Signature, want.Signature)
			}
			proof, err := CreatePresentationSignature(tok, c.HolderSeedHex, req, c.Challenge)
			if err != nil {
				t.Fatalf("create proof: %v", err)
			}
			if proof != c.ExpectedPresentationSignature {
				t.Fatalf("proof\n got %s\nwant %s", proof, c.ExpectedPresentationSignature)
			}
			res := VerifyTokenObj(tok, req, VerifyTokenOptions{
				TrustedKeys:           []string{want.PublicKey},
				PresentationSignature: proof,
				Challenge:             c.Challenge,
				Now:                   hbNow,
			})
			if !res.Allow || res.Error != "" {
				t.Fatalf("got allow=%v error=%q, want allow=true and no error", res.Allow, res.Error)
			}
		})
	}
}

func TestHolderBindingMintedBearerTokenVerifies(t *testing.T) {
	v := hbLoad(t)
	issuer := v.Keys["issuer_primary"]
	tok, err := Mint(hbPolicy, issuer.SeedHex, MintOptions{})
	if err != nil {
		t.Fatalf("mint: %v", err)
	}
	if tok.Version != "0.3.0" {
		t.Fatalf("minted version %q, want 0.3.0", tok.Version)
	}
	req := map[string]any{"action": "payments.create", "amount": 1250.0}
	res := VerifyTokenObj(tok, req, VerifyTokenOptions{TrustedKeys: []string{issuer.PublicKeyHex}, Now: hbNow})
	if !res.Allow || res.Error != "" {
		t.Fatalf("got allow=%v error=%q, want allow=true and no error", res.Allow, res.Error)
	}
}

func TestHolderBindingMintedTokenRefusedByVerifierTrustingAnotherIssuer(t *testing.T) {
	v := hbLoad(t)
	tok, err := Mint(hbPolicy, v.Keys["issuer_untrusted"].SeedHex, MintOptions{})
	if err != nil {
		t.Fatalf("mint: %v", err)
	}
	req := map[string]any{"action": "payments.create", "amount": 1250.0}
	res := VerifyTokenObj(tok, req, VerifyTokenOptions{TrustedKeys: []string{v.Keys["issuer_primary"].PublicKeyHex}, Now: hbNow})
	if res.Allow || res.Error != "untrusted issuer key" {
		t.Fatalf("got allow=%v error=%q, want allow=false error=%q", res.Allow, res.Error, "untrusted issuer key")
	}
}

func TestHolderBindingMintFailsWhenAFieldContainsNUL(t *testing.T) {
	v := hbLoad(t)
	seed := v.Keys["issuer_primary"].SeedHex
	holder := v.Keys["holder"].PublicKeyHex
	cases := map[string]struct {
		policy string
		opts   MintOptions
	}{
		"policy":                {hbPolicy + "\x00(or)", MintOptions{}},
		"pop_key":               {hbPolicy, MintOptions{PoPKey: holder[:len(holder)-1] + "\x00"}},
		"expires":               {hbPolicy, MintOptions{Expires: "2099-01-01T00:00:00Z\x00"}},
		"merkle_root":           {hbPolicy, MintOptions{MerkleRoot: "ab\x00cd"}},
		"hash_chain_commitment": {hbPolicy, MintOptions{HashChainCommitment: "ab\x00cd"}},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			tok, err := Mint(c.policy, seed, c.opts)
			if err == nil {
				t.Fatalf("expected an error, got token %+v", tok)
			}
		})
	}
}

// Contract sections 1, 3, 4, 6 and 7: whole tokens and their outcomes. Each
// case is checked through both entry points: the token as JSON text, as it
// arrives on the wire, and the token as a parsed object.
func TestHolderBindingVerification(t *testing.T) {
	v := hbLoad(t)
	for _, c := range v.VerificationCases {
		wantErr := hbStr(c.Expected.Error) // "" for allowed and for policy-denied
		t.Run(c.Name+"/json", func(t *testing.T) {
			res := VerifyToken(string(c.Token), hbRequest(t, c.RequestJSON), hbOptions(c))
			if res.Allow != c.Expected.Allow || res.Error != wantErr {
				t.Fatalf("got allow=%v error=%q, want allow=%v error=%q", res.Allow, res.Error, c.Expected.Allow, wantErr)
			}
		})
		t.Run(c.Name+"/object", func(t *testing.T) {
			res := VerifyTokenObj(hbToken(t, c.Token), hbRequest(t, c.RequestJSON), hbOptions(c))
			if res.Allow != c.Expected.Allow || res.Error != wantErr {
				t.Fatalf("got allow=%v error=%q, want allow=%v error=%q", res.Allow, res.Error, c.Expected.Allow, wantErr)
			}
		})
	}
}

func TestHolderBindingZeroOptionsRefuseWithNoTrustedKeys(t *testing.T) {
	// Hole 2: a verifier that is told nothing must not fall back to the
	// token's own public_key.
	v := hbLoad(t)
	c := hbFindCase(t, v, "bearer_valid")
	res := VerifyTokenObj(hbToken(t, c.Token), hbRequest(t, c.RequestJSON), VerifyTokenOptions{})
	if res.Allow || res.Error != "no trusted keys" {
		t.Fatalf("got allow=%v error=%q, want allow=false error=%q", res.Allow, res.Error, "no trusted keys")
	}
}

func TestHolderBindingHolderTokenRefusesNaNInRequest(t *testing.T) {
	v := hbLoad(t)
	c := hbFindCase(t, v, "holder_valid")
	req := hbRequest(t, c.RequestJSON)
	req["weight"] = math.NaN()
	res := VerifyTokenObj(hbToken(t, c.Token), req, hbOptions(c))
	if res.Allow || res.Error != "request cannot be canonicalized" {
		t.Fatalf("got allow=%v error=%q, want allow=false error=%q", res.Allow, res.Error, "request cannot be canonicalized")
	}
}
