using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using AgentSafe.Spl;
using Xunit;

namespace AgentSafe.Spl.Tests;

/// <summary>
/// Token format 0.3.0 (holder binding), tested against the shared vectors.
///
/// Every expected value comes from examples/crypto/holder_binding_vectors.json,
/// which is generated from the public contract independently of this SDK, or is
/// stated directly by the contract. Nothing here is recorded from SDK output.
///
/// Requests here are dictionaries of SPL nodes, which have no map variant, so
/// vector cases whose request has an object below the top level (node_model
/// false) cannot be expressed and are left to the SDKs with JSON-shaped requests.
///
/// The C# standard library has no Ed25519, so the caller supplies the check as
/// VerifyOptions.Ed25519Verify. The verification evidence comes in three kinds
/// and they are never mixed:
///   1. RefusedBeforeTheSignatureCheck: cases the contract refuses at check
///      steps 1 to 3, with no delegate. No signature is involved.
///   2. Composition with a lookup delegate: the delegate answers true only for
///      a (public key, message, signature) triple listed in the vector file's
///      ed25519_valid_triples, which the generator computed with real Ed25519.
///      A case gives its expected outcome only if the SDK builds the right
///      signed text and proof text and hands the right key and signature to
///      the check. This does NOT show that any Ed25519 implementation works.
///   3. No delegate in a build without AGENTSAFE_ED25519: every case that
///      reaches the signature check must refuse with
///      "signature verification unavailable" and must never allow.
/// </summary>
public class HolderBindingTests
{
    static readonly JsonElement Vectors = LoadVectors();

    static JsonElement LoadVectors()
    {
        var path = Path.Combine("..", "..", "..", "..", "..", "..", "examples", "crypto", "holder_binding_vectors.json");
        using var doc = JsonDocument.Parse(File.ReadAllText(path, Encoding.UTF8));
        return doc.RootElement.Clone();
    }

    /// <summary>Errors the contract raises at check steps 1 to 3, before any signature is checked.</summary>
    static readonly HashSet<string> ErrorsBeforeSignature = new()
    {
        "no trusted keys",
        "unsupported token version",
        "legacy token names a holder",
        "legacy token refused",
        "untrusted issuer key",
    };

    // ------------------------------------------------------------------
    // Vector access
    // ------------------------------------------------------------------

    static List<JsonElement> Cases(string list)
    {
        var cases = Vectors.GetProperty(list).EnumerateArray().ToList();
        if (cases.Count == 0) throw new InvalidOperationException(list + " is empty");
        return cases;
    }

    static JsonElement Case(string list, string name) =>
        Cases(list).Single(c => c.GetProperty("name").GetString() == name);

    static string Str(JsonElement c, string key) => c.GetProperty(key).GetString()!;

    static string? OptStr(JsonElement c, string key) =>
        c.TryGetProperty(key, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;

    static IEnumerable<object[]> Names(string list, Func<JsonElement, bool> select)
    {
        var names = Cases(list).Where(select).Select(c => new object[] { Str(c, "name") }).ToList();
        if (names.Count == 0) throw new InvalidOperationException("no case selected from " + list);
        return names;
    }

    static bool NodeModel(JsonElement c) => c.GetProperty("node_model").GetBoolean();

    static bool ReachesSignatureCheck(JsonElement c)
    {
        var error = OptStr(c.GetProperty("expected"), "error");
        return error == null || !ErrorsBeforeSignature.Contains(error);
    }

    public static IEnumerable<object[]> SignedTextCases() => Names("signed_text_cases", _ => true);
    public static IEnumerable<object[]> CanonicalCases() => Names("canonical_request_cases", NodeModel);
    public static IEnumerable<object[]> CanonicalRejections() => Names("canonical_request_rejections", NodeModel);
    public static IEnumerable<object[]> CasesRefusedBeforeSignature() =>
        Names("verification_cases", c => !ReachesSignatureCheck(c));
    public static IEnumerable<object[]> AllVerificationCases() => Names("verification_cases", _ => true);
    public static IEnumerable<object[]> CasesReachingSignature() =>
        Names("verification_cases", ReachesSignatureCheck);

    // ------------------------------------------------------------------
    // Turning vector data into SDK inputs
    // ------------------------------------------------------------------

    static Node ToNode(JsonElement v) => v.ValueKind switch
    {
        JsonValueKind.Null => Node.Nil(),
        JsonValueKind.True => Node.Bool(true),
        JsonValueKind.False => Node.Bool(false),
        JsonValueKind.Number => Node.Num(v.GetDouble()),
        JsonValueKind.String => Node.Str(v.GetString()!),
        JsonValueKind.Array => Node.List(v.EnumerateArray().Select(ToNode).ToList()),
        _ => throw new InvalidOperationException("a nested object cannot be expressed as an SPL node"),
    };

    static Dictionary<string, Node> Request(JsonElement c)
    {
        using var doc = JsonDocument.Parse(Str(c, "request_json"));
        var req = new Dictionary<string, Node>();
        foreach (var member in doc.RootElement.EnumerateObject()) req[member.Name] = ToNode(member.Value);
        return req;
    }

    static Dictionary<string, Node> Single(string name, Node value) => new() { [name] = value };

    static VerifyOptions Options(JsonElement c, Func<byte[], byte[], byte[], bool>? ed25519Verify)
    {
        var keys = c.GetProperty("trusted_keys");
        return new VerifyOptions
        {
            // A null list in the vector file stays null: no list supplied.
            TrustedKeys = keys.ValueKind == JsonValueKind.Array
                ? keys.EnumerateArray().Select(k => k.GetString()!).ToList()
                : null!,
            PresentationSignature = OptStr(c, "presentation_signature"),
            Challenge = OptStr(c, "challenge"),
            AllowLegacyBearer = c.GetProperty("allow_legacy_bearer").GetBoolean(),
            Ed25519Verify = ed25519Verify,
        };
    }

    static VerifyTokenResult Verify(
        JsonElement c,
        Func<byte[], byte[], byte[], bool>? ed25519Verify,
        Dictionary<string, Node>? request = null,
        string? tokenJson = null)
    {
        var token = Token.FromJson(tokenJson ?? c.GetProperty("token").GetRawText());
        var env = new Env { Req = request ?? Request(c) };
        return Token.VerifyToken(token, env, Options(c, ed25519Verify));
    }

    /// <summary>The case's token JSON with one member replaced.</summary>
    static string TokenWith(JsonElement c, string member, string value)
    {
        var token = JsonNode.Parse(c.GetProperty("token").GetRawText())!.AsObject();
        token[member] = value;
        return token.ToJsonString();
    }

    // ------------------------------------------------------------------
    // Stand-ins for the caller-supplied Ed25519 check
    // ------------------------------------------------------------------

    static string TripleKey(string publicKeyHex, string messageHex, string signatureHex) =>
        publicKeyHex.ToLowerInvariant() + ":" + messageHex.ToLowerInvariant() + ":" + signatureHex.ToLowerInvariant();

    static readonly HashSet<string> ValidTriples = Cases("ed25519_valid_triples")
        .Select(t => TripleKey(Str(t, "public_key_hex"), Str(t, "message_hex"), Str(t, "signature_hex")))
        .ToHashSet();

    /// <summary>
    /// Records every call the SDK makes to the check. An exception thrown
    /// inside the delegate would be turned into a refusal by the SDK, so
    /// wrong-length arguments are recorded here and asserted by the test.
    /// </summary>
    sealed class CheckRecorder
    {
        public int Calls;
        public readonly List<string> WrongLengthCalls = new();

        void Record(byte[] message, byte[] signature, byte[] publicKey)
        {
            Calls++;
            if (signature.Length != 64 || publicKey.Length != 32)
                WrongLengthCalls.Add($"signature {signature.Length} bytes, key {publicKey.Length} bytes");
        }

        /// <summary>True only for a triple the vector file lists as genuinely valid.</summary>
        public bool Lookup(byte[] message, byte[] signature, byte[] publicKey)
        {
            Record(message, signature, publicKey);
            return ValidTriples.Contains(TripleKey(Hex(publicKey), Hex(message), Hex(signature)));
        }

        /// <summary>Says yes to everything: only the SDK's own checks can refuse.</summary>
        public bool AcceptAll(byte[] message, byte[] signature, byte[] publicKey)
        {
            Record(message, signature, publicKey);
            return true;
        }
    }

    static string Hex(byte[] bytes) => Convert.ToHexString(bytes).ToLowerInvariant();

    // ------------------------------------------------------------------
    // Contract section 2: the bytes the issuer signs
    // ------------------------------------------------------------------

    [Theory]
    [MemberData(nameof(SignedTextCases))]
    public void SignedTextMatchesVector(string name)
    {
        var c = Case("signed_text_cases", name);
        var got = Token.SigningPayload(
            Str(c, "policy"),
            OptStr(c, "merkle_root"),
            OptStr(c, "hash_chain_commitment"),
            c.GetProperty("sealed").GetBoolean(),
            OptStr(c, "expires"),
            OptStr(c, "pop_key"));
        Assert.Equal(Str(c, "expected_hex"), Hex(got));
    }

    // ------------------------------------------------------------------
    // Contract section 5: canonical request bytes
    // ------------------------------------------------------------------

    [Theory]
    [MemberData(nameof(CanonicalCases))]
    public void CanonicalRequestMatchesVector(string name)
    {
        var c = Case("canonical_request_cases", name);
        var got = Token.CanonicalRequest(Request(c));
        Assert.Equal(Str(c, "expected_hex"), Hex(got));
    }

    [Theory]
    [MemberData(nameof(CanonicalRejections))]
    public void CanonicalRequestRejectsVector(string name)
    {
        var req = Request(Case("canonical_request_rejections", name));
        Assert.Throws<SplException>(() => Token.CanonicalRequest(req));
    }

    [Fact]
    public void CanonicalRequestRejectsNaN()
    {
        var req = Single("amount", Node.Num(double.NaN));
        Assert.Throws<SplException>(() => Token.CanonicalRequest(req));
    }

    [Fact]
    public void CanonicalRequestRejectsPositiveInfinity()
    {
        var req = Single("amount", Node.Num(double.PositiveInfinity));
        Assert.Throws<SplException>(() => Token.CanonicalRequest(req));
    }

    [Fact]
    public void CanonicalRequestRejectsNegativeInfinity()
    {
        var req = Single("amount", Node.Num(double.NegativeInfinity));
        Assert.Throws<SplException>(() => Token.CanonicalRequest(req));
    }

    [Fact]
    public void CanonicalRequestRejectsSymbol()
    {
        var req = Single("payee", Node.Sym("tallis"));
        Assert.Throws<SplException>(() => Token.CanonicalRequest(req));
    }

    [Fact]
    public void CanonicalRequestRejectsSymbolInsideList()
    {
        var req = Single("items", Node.List(new List<Node>
        {
            Node.Num(1), Node.List(new List<Node> { Node.Sym("tallis") }),
        }));
        Assert.Throws<SplException>(() => Token.CanonicalRequest(req));
    }

    [Fact]
    public void CanonicalRequestRejectsLoneSurrogateInValue()
    {
        var req = Single("payee", Node.Str("Tallis \uD800 Freight"));
        Assert.Throws<SplException>(() => Token.CanonicalRequest(req));
    }

    [Fact]
    public void CanonicalRequestRejectsLoneSurrogateInKey()
    {
        var req = Single("pay\uDC00ee", Node.Str("Tallis Freight"));
        Assert.Throws<SplException>(() => Token.CanonicalRequest(req));
    }

    [Fact]
    public void CanonicalRequestWritesNegativeZeroAsZero()
    {
        var got = Token.CanonicalRequest(Single("n", Node.Num(-0.0)));
        Assert.Equal("{\"n\":0}", Encoding.UTF8.GetString(got));
    }

    [Fact]
    public void CanonicalRequestWritesNilAndBooleansAsJsonLiterals()
    {
        var req = new Dictionary<string, Node>
        {
            ["n"] = Node.Nil(),
            ["t"] = Node.Bool(true),
            ["f"] = Node.Bool(false),
        };
        Assert.Equal("{\"f\":false,\"n\":null,\"t\":true}", Encoding.UTF8.GetString(Token.CanonicalRequest(req)));
    }

    // ------------------------------------------------------------------
    // Contract sections 1, 3, 4 and 7, steps 1 to 3: refusals that happen
    // before any signature is checked. Every build.
    // ------------------------------------------------------------------

    [Theory]
    [MemberData(nameof(CasesRefusedBeforeSignature))]
    public void RefusedBeforeTheSignatureCheck(string name)
    {
        var c = Case("verification_cases", name);
        var result = Verify(c, null);
        Assert.False(result.Allow);
        Assert.Equal(Str(c.GetProperty("expected"), "error"), result.Error);
    }

    [Fact]
    public void UntouchedOptionsRefuseWithNoTrustedKeys()
    {
        // Hole 2: a verifier that is told nothing must not fall back to the
        // token's own public_key.
        var c = Case("verification_cases", "bearer_valid");
        var token = Token.FromJson(c.GetProperty("token").GetRawText());
        var result = Token.VerifyToken(token, new Env { Req = Request(c) }, new VerifyOptions());
        Assert.False(result.Allow);
        Assert.Equal("no trusted keys", result.Error);
    }

    // ------------------------------------------------------------------
    // Composition with a lookup delegate. The delegate knows which triples
    // are valid; the SDK must build the right message and pick the right key
    // and signature for every case to give its expected outcome. Not evidence
    // that an Ed25519 implementation works.
    // ------------------------------------------------------------------

    [Theory]
    [MemberData(nameof(AllVerificationCases))]
    public void LookupDelegate_CaseGivesContractOutcome(string name)
    {
        var c = Case("verification_cases", name);
        var expected = c.GetProperty("expected");
        var check = new CheckRecorder();
        var result = Verify(c, check.Lookup);
        Assert.Equal(expected.GetProperty("allow").GetBoolean(), result.Allow);
        // A policy denial carries no error; a refusal carries exactly the contract string.
        Assert.Equal(OptStr(expected, "error"), result.Error);
        Assert.Empty(check.WrongLengthCalls);
    }

    [Theory]
    [MemberData(nameof(CasesRefusedBeforeSignature))]
    public void LookupDelegate_IsNotConsultedForCasesRefusedBeforeTheSignatureCheck(string name)
    {
        var check = new CheckRecorder();
        Verify(Case("verification_cases", name), check.Lookup);
        Assert.Equal(0, check.Calls);
    }

    [Fact]
    public void LookupDelegate_HolderBoundTokenRefusesNaNInRequest()
    {
        var c = Case("verification_cases", "holder_valid");
        var req = Request(c);
        req["weight"] = Node.Num(double.NaN);
        var result = Verify(c, new CheckRecorder().Lookup, req);
        Assert.False(result.Allow);
        Assert.Equal("request cannot be canonicalized", result.Error);
    }

    [Fact]
    public void LookupDelegate_HolderBoundTokenRefusesSymbolInRequest()
    {
        var c = Case("verification_cases", "holder_valid");
        var req = Request(c);
        req["note"] = Node.Sym("urgent");
        var result = Verify(c, new CheckRecorder().Lookup, req);
        Assert.False(result.Allow);
        Assert.Equal("request cannot be canonicalized", result.Error);
    }

    // ------------------------------------------------------------------
    // The SDK checks lengths itself before calling the delegate. The delegate
    // here accepts everything, so only the SDK's own check can refuse.
    // ------------------------------------------------------------------

    [Fact]
    public void AcceptAllDelegate_ControlCaseIsAllowed()
    {
        // Shows the accept-all delegate really is what decides the cases below.
        var c = Case("verification_cases", "holder_valid");
        var check = new CheckRecorder();
        var result = Verify(c, check.AcceptAll);
        Assert.True(result.Allow);
        Assert.Null(result.Error);
        Assert.Equal(2, check.Calls);
        Assert.Empty(check.WrongLengthCalls);
    }

    [Fact]
    public void IssuerSignatureOf63BytesNeverReachesTheDelegate()
    {
        var c = Case("verification_cases", "bearer_valid");
        var signature = Str(c.GetProperty("token"), "signature");
        var check = new CheckRecorder();
        var result = Verify(c, check.AcceptAll, tokenJson: TokenWith(c, "signature", signature[..^2]));
        Assert.False(result.Allow);
        Assert.Equal("invalid signature", result.Error);
        Assert.Equal(0, check.Calls);
    }

    [Fact]
    public void IssuerSignatureOf65BytesNeverReachesTheDelegate()
    {
        var c = Case("verification_cases", "bearer_valid");
        var signature = Str(c.GetProperty("token"), "signature");
        var check = new CheckRecorder();
        var result = Verify(c, check.AcceptAll, tokenJson: TokenWith(c, "signature", signature + "00"));
        Assert.False(result.Allow);
        Assert.Equal("invalid signature", result.Error);
        Assert.Equal(0, check.Calls);
    }

    [Fact]
    public void IssuerSignatureThatIsNotHexNeverReachesTheDelegate()
    {
        var c = Case("verification_cases", "bearer_valid");
        var check = new CheckRecorder();
        var result = Verify(c, check.AcceptAll, tokenJson: TokenWith(c, "signature", new string('z', 128)));
        Assert.False(result.Allow);
        Assert.Equal("invalid signature", result.Error);
        Assert.Equal(0, check.Calls);
    }

    [Fact]
    public void IssuerKeyOf31BytesNeverReachesTheDelegate()
    {
        // The token names a 31-byte key and the caller trusts that same key,
        // so step 3 passes and the length check at step 4 must refuse.
        var c = Case("verification_cases", "bearer_valid");
        var shortKey = Str(c.GetProperty("token"), "public_key")[..^2];
        var token = Token.FromJson(TokenWith(c, "public_key", shortKey));
        var check = new CheckRecorder();
        var options = new VerifyOptions
        {
            TrustedKeys = new List<string> { shortKey },
            Ed25519Verify = check.AcceptAll,
        };
        var result = Token.VerifyToken(token, new Env { Req = Request(c) }, options);
        Assert.False(result.Allow);
        // The amendment fixes that the delegate is not called and the token is
        // refused; it leaves open whether a malformed key is turned away at
        // step 3 or at step 4, so either of those two errors is accepted.
        Assert.Contains(result.Error, new[] { "invalid signature", "untrusted issuer key" });
        Assert.Equal(0, check.Calls);
    }

    [Fact]
    public void PresentationSignatureOf63BytesNeverReachesTheDelegate()
    {
        var c = Case("verification_cases", "holder_valid");
        var check = new CheckRecorder();
        var options = new VerifyOptions
        {
            TrustedKeys = c.GetProperty("trusted_keys").EnumerateArray().Select(k => k.GetString()!).ToList(),
            PresentationSignature = Str(c, "presentation_signature")[..^2],
            Challenge = Str(c, "challenge"),
            Ed25519Verify = check.AcceptAll,
        };
        var token = Token.FromJson(c.GetProperty("token").GetRawText());
        var result = Token.VerifyToken(token, new Env { Req = Request(c) }, options);
        Assert.False(result.Allow);
        Assert.Equal("invalid presentation signature", result.Error);
        // Only the issuer signature was checked.
        Assert.Equal(1, check.Calls);
        Assert.Empty(check.WrongLengthCalls);
    }

    [Fact]
    public void HolderKeyOf31BytesNeverReachesTheDelegate()
    {
        // The accept-all delegate passes the issuer check, so the token's
        // 31-byte pop_key is reached and the SDK's length check must refuse.
        var c = Case("verification_cases", "holder_valid");
        var shortKey = Str(c.GetProperty("token"), "pop_key")[..^2];
        var check = new CheckRecorder();
        var result = Verify(c, check.AcceptAll, tokenJson: TokenWith(c, "pop_key", shortKey));
        Assert.False(result.Allow);
        Assert.Equal("invalid presentation signature", result.Error);
        Assert.Equal(1, check.Calls);
        Assert.Empty(check.WrongLengthCalls);
    }

    // ------------------------------------------------------------------
    // A delegate that throws refuses that step.
    // ------------------------------------------------------------------

    [Fact]
    public void DelegateThatThrowsOnTheIssuerCheckRefusesWithInvalidSignature()
    {
        var c = Case("verification_cases", "bearer_valid");
        var result = Verify(c, (_, _, _) => throw new InvalidOperationException("check failed"));
        Assert.False(result.Allow);
        Assert.Equal("invalid signature", result.Error);
    }

    [Fact]
    public void DelegateThatThrowsOnTheHolderCheckRefusesWithInvalidPresentationSignature()
    {
        var c = Case("verification_cases", "holder_valid");
        var holderKey = Str(c.GetProperty("token"), "pop_key");
        var check = new CheckRecorder();
        var result = Verify(c, (message, signature, publicKey) =>
        {
            if (Hex(publicKey) == holderKey) throw new InvalidOperationException("check failed");
            return check.Lookup(message, signature, publicKey);
        });
        Assert.False(result.Allow);
        Assert.Equal("invalid presentation signature", result.Error);
        // The issuer check ran and passed before the holder check threw.
        Assert.Equal(1, check.Calls);
    }

#if !AGENTSAFE_ED25519
    // ------------------------------------------------------------------
    // No delegate, build without Ed25519: the issuer signature cannot be
    // checked, so nothing that needs it may be allowed. This covers every
    // positive case in the vectors as well as every attack caught at step 4
    // or later.
    // ------------------------------------------------------------------

    [Theory]
    [MemberData(nameof(CasesReachingSignature))]
    public void NoDelegate_DefaultBuildRefusesEveryCaseThatNeedsASignature(string name)
    {
        var result = Verify(Case("verification_cases", name), null);
        Assert.False(result.Allow);
        Assert.Equal("signature verification unavailable", result.Error);
    }
#endif
}
