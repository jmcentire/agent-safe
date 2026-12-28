package spl

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"
)

// Token represents a signed Agent-Safe capability token.
type Token struct {
	Version              string `json:"version"`
	Policy               string `json:"policy"`
	MerkleRoot           string `json:"merkle_root,omitempty"`
	HashChainCommitment  string `json:"hash_chain_commitment,omitempty"`
	Sealed               bool   `json:"sealed"`
	Expires              string `json:"expires,omitempty"`
	PublicKey            string `json:"public_key"`
	Signature            string `json:"signature"`
	PoPKey               string `json:"pop_key,omitempty"`
}

// GenerateKeypair creates a new Ed25519 keypair.
// Returns (publicKeyHex, privateKeyHex).
func GenerateKeypair() (string, string) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	return hex.EncodeToString(pub), hex.EncodeToString(priv.Seed())
}

// MintOptions configures token minting.
type MintOptions struct {
	MerkleRoot          string
	HashChainCommitment string
	Sealed              bool
	Expires             string
	PoPKey              string
}

func validTokenField(s string) bool {
	return utf8.ValidString(s) && !strings.ContainsRune(s, '\x00')
}

func legacyPayload(policy, merkleRoot, hashChainCommitment string, sealed bool, expires string) []byte {
	flag := "0"
	if sealed {
		flag = "1"
	}
	fields := []string{strings.TrimSpace(policy), merkleRoot, hashChainCommitment, flag, expires}
	for _, field := range fields {
		if !validTokenField(field) {
			return nil
		}
	}
	return []byte(strings.Join(fields, "\x00"))
}

// SigningPayload builds the 0.3.0 issuer payload, returning nil for invalid fields.
func SigningPayload(policy, merkleRoot, hashChainCommitment string, sealed bool, expires, popKey string) []byte {
	body := legacyPayload(policy, merkleRoot, hashChainCommitment, sealed, expires)
	if body == nil {
		return nil
	}
	if popKey != "" {
		key, err := hex.DecodeString(popKey)
		if err != nil || len(key) != ed25519.PublicKeySize {
			return nil
		}
	}
	return []byte(strings.Join([]string{"agent-safe-token", "0.3.0", string(body), popKey}, "\x00"))
}

func proofDigest(payload []byte, req map[string]any, challenge string) ([]byte, error) {
	if challenge == "" || !validTokenField(challenge) {
		return nil, fmt.Errorf("PoP binding requires challenge")
	}
	request, err := CanonicalRequest(req)
	if err != nil {
		return nil, err
	}
	text := strings.Join([]string{
		"agent-safe-pop", "0.3.0", hex.EncodeToString(SHA256Hash(payload)),
		hex.EncodeToString(SHA256Hash(request)), challenge,
	}, "\x00")
	return SHA256Hash([]byte(text)), nil
}

// Mint creates a signed capability token.
func Mint(policy string, privateKeyHex string, opts MintOptions) (*Token, error) {
	seed, err := hex.DecodeString(privateKeyHex)
	if err != nil {
		return nil, fmt.Errorf("invalid private key hex: %w", err)
	}
	if len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("private key must be %d bytes, got %d", ed25519.SeedSize, len(seed))
	}

	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)

	payload := SigningPayload(policy, opts.MerkleRoot, opts.HashChainCommitment, opts.Sealed, opts.Expires, opts.PoPKey)
	if payload == nil {
		return nil, fmt.Errorf("invalid signature")
	}
	sig := ed25519.Sign(priv, payload)

	return &Token{
		Version:             "0.3.0",
		Policy:              strings.TrimSpace(policy),
		MerkleRoot:          opts.MerkleRoot,
		HashChainCommitment: opts.HashChainCommitment,
		Sealed:              opts.Sealed,
		Expires:             opts.Expires,
		PublicKey:           hex.EncodeToString(pub),
		Signature:           hex.EncodeToString(sig),
		PoPKey:              opts.PoPKey,
	}, nil
}

// CreatePresentationSignature creates a PoP presentation signature for a token.
func CreatePresentationSignature(t *Token, agentPrivateKeyHex string, req map[string]any, challenge string) (string, error) {
	seed, err := hex.DecodeString(agentPrivateKeyHex)
	if err != nil {
		return "", fmt.Errorf("invalid agent private key hex: %w", err)
	}
	if len(seed) != ed25519.SeedSize {
		return "", fmt.Errorf("agent private key must be %d bytes, got %d", ed25519.SeedSize, len(seed))
	}
	priv := ed25519.NewKeyFromSeed(seed)
	if t == nil {
		return "", fmt.Errorf("invalid signature")
	}
	payload := SigningPayload(t.Policy, t.MerkleRoot, t.HashChainCommitment, t.Sealed, t.Expires, t.PoPKey)
	if payload == nil {
		return "", fmt.Errorf("invalid signature")
	}
	digest, err := proofDigest(payload, req, challenge)
	if err != nil {
		return "", err
	}
	sig := ed25519.Sign(priv, digest)
	return hex.EncodeToString(sig), nil
}

// VerifyTokenOptions configures token verification.
type VerifyTokenOptions struct {
	Vars        map[string]any
	PerDayCount func(action, day string) int
	Crypto      struct {
		DPoPOk   func() bool
		MerkleOk func(tuple []any) bool
		VRFOk    func(day string, amount float64) bool
		ThreshOk func() bool
	}
	Now                   string
	TrustedKeys           []string
	Challenge             string
	AllowLegacyBearer     bool
	PresentationSignature string
}

// VerifyTokenResult is the result of token verification.
type VerifyTokenResult struct {
	Allow  bool
	Sealed bool
	Error  string
}

// VerifyToken verifies a token's signature and evaluates its policy.
func VerifyToken(tokenJSON string, req map[string]any, opts VerifyTokenOptions) VerifyTokenResult {
	if len(opts.TrustedKeys) == 0 {
		return VerifyTokenResult{Error: "no trusted keys"}
	}
	var t Token
	if err := json.Unmarshal([]byte(tokenJSON), &t); err != nil {
		return VerifyTokenResult{Allow: false, Error: "invalid token JSON: " + err.Error()}
	}

	return VerifyTokenObj(&t, req, opts)
}

// VerifyTokenObj verifies a token object and evaluates its policy.
func VerifyTokenObj(t *Token, req map[string]any, opts VerifyTokenOptions) VerifyTokenResult {
	if len(opts.TrustedKeys) == 0 {
		return VerifyTokenResult{Error: "no trusted keys"}
	}
	if t == nil {
		return VerifyTokenResult{Error: "unsupported token version"}
	}
	refuse := func(message string) VerifyTokenResult {
		return VerifyTokenResult{Sealed: t.Sealed, Error: message}
	}
	legacy := t.Version == "0.2.0"
	if !legacy && t.Version != "0.3.0" {
		return refuse("unsupported token version")
	}
	if legacy {
		if t.PoPKey != "" {
			return refuse("legacy token names a holder")
		}
		if !opts.AllowLegacyBearer {
			return refuse("legacy token refused")
		}
	}

	issuer, err := hex.DecodeString(t.PublicKey)
	if err != nil || len(issuer) != ed25519.PublicKeySize {
		return refuse("untrusted issuer key")
	}
	var trusted string
	for _, candidate := range opts.TrustedKeys {
		key, err := hex.DecodeString(candidate)
		if err == nil && bytes.Equal(key, issuer) {
			trusted = candidate
			break
		}
	}
	if trusted == "" {
		return refuse("untrusted issuer key")
	}

	var payload []byte
	if legacy {
		payload = legacyPayload(t.Policy, t.MerkleRoot, t.HashChainCommitment, t.Sealed, t.Expires)
	} else {
		payload = SigningPayload(t.Policy, t.MerkleRoot, t.HashChainCommitment, t.Sealed, t.Expires, t.PoPKey)
	}
	if payload == nil || !VerifyEd25519(payload, t.Signature, trusted) {
		return refuse("invalid signature")
	}

	// Check expiration
	if t.Expires != "" {
		exp, err := time.Parse(time.RFC3339, t.Expires)
		if err == nil {
			now := time.Now()
			if opts.Now != "" {
				if n, err := time.Parse(time.RFC3339, opts.Now); err == nil {
					now = n
				}
			}
			if now.After(exp) {
				return VerifyTokenResult{Allow: false, Sealed: t.Sealed, Error: "token expired"}
			}
		}
	}

	if t.PoPKey != "" {
		if opts.PresentationSignature == "" {
			return refuse("PoP binding requires presentation signature")
		}
		digest, err := proofDigest(payload, req, opts.Challenge)
		if err != nil {
			return refuse(err.Error())
		}
		if !VerifyEd25519(digest, opts.PresentationSignature, t.PoPKey) {
			return refuse("invalid presentation signature")
		}
	}

	// Parse policy
	ast, err := Parse(t.Policy)
	if err != nil {
		return VerifyTokenResult{Allow: false, Sealed: t.Sealed, Error: "parse error: " + err.Error()}
	}

	// Set up defaults
	perDayCount := opts.PerDayCount
	if perDayCount == nil {
		perDayCount = func(_, _ string) int { return 0 }
	}
	dpopOk := opts.Crypto.DPoPOk
	if dpopOk == nil {
		dpopOk = func() bool { return false }
	}
	merkleOk := opts.Crypto.MerkleOk
	if merkleOk == nil {
		merkleOk = func(_ []any) bool { return false }
	}
	vrfOk := opts.Crypto.VRFOk
	if vrfOk == nil {
		vrfOk = func(_ string, _ float64) bool { return false }
	}
	threshOk := opts.Crypto.ThreshOk
	if threshOk == nil {
		threshOk = func() bool { return false }
	}

	vars := opts.Vars
	if vars == nil {
		vars = map[string]any{}
	}
	if opts.Now != "" {
		vars["now"] = opts.Now
	}

	env := Env{
		Req:         req,
		Vars:        vars,
		PerDayCount: perDayCount,
		Crypto: struct {
			DPoPOk   func() bool
			MerkleOk func(tuple []any) bool
			VRFOk    func(day string, amount float64) bool
			ThreshOk func() bool
		}{
			DPoPOk:   dpopOk,
			MerkleOk: merkleOk,
			VRFOk:    vrfOk,
			ThreshOk: threshOk,
		},
	}

	allow, err := Verify(ast, env)
	if err != nil {
		return VerifyTokenResult{Allow: false, Sealed: t.Sealed, Error: err.Error()}
	}

	return VerifyTokenResult{Allow: allow, Sealed: t.Sealed}
}
