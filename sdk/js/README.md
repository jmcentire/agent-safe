# JS SPL Verifier (Minimal)

Build:
```bash
npm i
npm run build
```

Run demo:
```bash
node dist/index.js ../../examples/policies/family_gifts.spl ../../examples/requests/gift_50_niece.json
```

## Token verification

Configure trusted issuer keys independently of the token. The host must issue
an unpredictable challenge for each presentation and accept it only once.

~~~typescript
import { createPresentationSignature, verifyToken } from 'agent-safe-spl/token';

// Holder
const presentationSignature = createPresentationSignature(token, holderPrivateKey, request, challenge);

// Verifier
const result = verifyToken(token, request, {
  trustedKeys: [issuerPublicKey], presentationSignature, challenge,
});
~~~
