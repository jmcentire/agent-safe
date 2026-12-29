# Agent-Safe SPL — C# SDK

C# implementation of the SPL (Safe Policy Lisp) evaluator for Agent-Safe capability tokens.

## Requirements

- .NET 10.0+
- Token verification requires a host Ed25519 verifier in this build.

## Build & Test

```bash
cd sdk/csharp
dotnet test
```

## Usage

```csharp
using AgentSafe.Spl;

var ast = Parser.Parse("(and (= (get req \"action\") \"read\") (<= (get req \"amount\") 100))");

var env = new Env();
env.Req["action"] = Node.Str("read");
env.Req["amount"] = Node.Num(50.0);

var result = Verifier.Verify(ast, env);
Console.WriteLine(result.Allow ? "ALLOW" : "DENY");
```

## Signed tokens

Supply a trusted Ed25519 implementation that checks the message, signature and
public key in that order. Configure issuer keys independently of the token.
For holder presentations, issue an unpredictable challenge and accept it only once.

~~~csharp
var options = new VerifyOptions
{
    TrustedKeys = new[] { issuerPublicKey },
    Ed25519Verify = verifyEd25519,
    PresentationSignature = presentationSignature,
    Challenge = challenge
};
var decision = Token.VerifyToken(token, env, options);
~~~

The SDK calls the verifier for both signatures. Without a verifier this build
returns `signature verification unavailable` after the issuer trust checks.

## Dependencies

Zero external dependencies. .NET 10+ provides SHA-256 via the standard library.
