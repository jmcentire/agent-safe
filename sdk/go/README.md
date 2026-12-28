# Go SPL Verifier (Minimal)

Run demo:
```bash
go run ./verify ../../examples/policies/family_gifts.spl ../../examples/requests/gift_50_niece.json
```

## Token verification

Configure issuer keys independently of the token. For holder-bound tokens,
the verifier issues a fresh unpredictable challenge and accepts it only once.

~~~go
// Holder
proof, err := spl.CreatePresentationSignature(token, holderPrivateKey, req, challenge)
if err != nil {
    panic(err)
}

// Verifier
result := spl.VerifyTokenObj(token, req, spl.VerifyTokenOptions{
    TrustedKeys:           []string{issuerPublicKey},
    PresentationSignature: proof,
    Challenge:             challenge,
})
~~~
