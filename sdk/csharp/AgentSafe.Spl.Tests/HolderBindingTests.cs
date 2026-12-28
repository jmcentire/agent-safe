using System.Text;
using System.Text.Json;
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
/// Ed25519 sits behind the compile symbol AGENTSAFE_ED25519. The verification
/// evidence is split three ways and never mixed:
///   1. RefusedBeforeTheSignatureCheck: cases the contract refuses at check
///      steps 1 to 3. No signature is involved; runs in every build.
///   2. DefaultBuildRefusesEveryCaseThatNeedsASignature: compiled only without
///      the symbol. Every case that reaches step 4, including every case the
///      vectors allow, must come back allow false with
///      "signature verification unavailable".
///   3. VerifiesWithRealSignatures: compiled only with the symbol. The same
///      cases must give the vector's outcome, with real Ed25519 checks.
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

    static VerifyOptions Options(JsonElement c)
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
        };
    }

    static VerifyTokenResult Verify(JsonElement c, Dictionary<string, Node>? request = null)
    {
        var token = Token.FromJson(c.GetProperty("token").GetRawText());
        var env = new Env { Req = request ?? Request(c) };
        return Token.VerifyToken(token, env, Options(c));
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
        var result = Verify(c);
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

#if AGENTSAFE_ED25519
    // ------------------------------------------------------------------
    // Built with Ed25519: real signed verification. Every case that reaches
    // the signature check must give the vector's outcome.
    // ------------------------------------------------------------------

    [Theory]
    [MemberData(nameof(CasesReachingSignature))]
    public void VerifiesWithRealSignatures(string name)
    {
        var c = Case("verification_cases", name);
        var expected = c.GetProperty("expected");
        var result = Verify(c);
        Assert.Equal(expected.GetProperty("allow").GetBoolean(), result.Allow);
        // A policy denial carries no error; a refusal carries exactly the contract string.
        Assert.Equal(OptStr(expected, "error"), result.Error);
    }

    [Fact]
    public void HolderBoundTokenRefusesNaNInRequest()
    {
        var c = Case("verification_cases", "holder_valid");
        var req = Request(c);
        req["weight"] = Node.Num(double.NaN);
        var result = Verify(c, req);
        Assert.False(result.Allow);
        Assert.Equal("request cannot be canonicalized", result.Error);
    }

    [Fact]
    public void HolderBoundTokenRefusesSymbolInRequest()
    {
        var c = Case("verification_cases", "holder_valid");
        var req = Request(c);
        req["note"] = Node.Sym("urgent");
        var result = Verify(c, req);
        Assert.False(result.Allow);
        Assert.Equal("request cannot be canonicalized", result.Error);
    }
#else
    // ------------------------------------------------------------------
    // Default build, no Ed25519: the issuer signature cannot be checked, so
    // nothing that needs it may be allowed. This covers every positive case
    // in the vectors as well as every attack caught at step 4 or later.
    // ------------------------------------------------------------------

    [Theory]
    [MemberData(nameof(CasesReachingSignature))]
    public void DefaultBuildRefusesEveryCaseThatNeedsASignature(string name)
    {
        var result = Verify(Case("verification_cases", name));
        Assert.False(result.Allow);
        Assert.Equal("signature verification unavailable", result.Error);
    }
#endif
}
