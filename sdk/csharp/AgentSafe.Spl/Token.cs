using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace AgentSafe.Spl;

/// <summary>
/// A signed Agent-Safe capability token.
/// </summary>
public class Token
{
    [JsonPropertyName("version")]
    public string Version { get; set; } = "";

    [JsonPropertyName("policy")]
    public string Policy { get; set; } = "";

    [JsonPropertyName("merkle_root")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? MerkleRoot { get; set; }

    [JsonPropertyName("hash_chain_commitment")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? HashChainCommitment { get; set; }

    [JsonPropertyName("sealed")]
    public bool Sealed { get; set; }

    [JsonPropertyName("expires")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Expires { get; set; }

    [JsonPropertyName("public_key")]
    public string PublicKey { get; set; } = "";

    [JsonPropertyName("signature")]
    public string Signature { get; set; } = "";

    [JsonPropertyName("pop_key")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? PoPKey { get; set; }

    /// <summary>
    /// Serialize this token to JSON.
    /// </summary>
    public string ToJson() => JsonSerializer.Serialize(this);

    /// <summary>
    /// Deserialize a token from JSON.
    /// </summary>
    public static Token FromJson(string json) =>
        JsonSerializer.Deserialize<Token>(json) ?? throw new SplException("invalid token JSON");

    private static readonly UTF8Encoding Utf8 = new(false, true);

    private static bool ValidKey(string? hex) =>
        hex is { Length: 64 } && hex.All(char.IsAsciiHexDigit);

    private static string LegacyPayload(string policy, string? merkleRoot, string? hashChainCommitment,
                                        bool sealed_, string? expires)
    {
        if (policy is null) throw new SplException("invalid signature");
        string[] fields = [policy.Trim(), merkleRoot ?? "", hashChainCommitment ?? "",
                           sealed_ ? "1" : "0", expires ?? ""];
        if (fields.Any(field => field.Contains('\0'))) throw new SplException("invalid signature");
        return string.Join("\0", fields);
    }

    public static byte[] SigningPayload(string policy, string? merkleRoot, string? hashChainCommitment,
                                        bool sealed_, string? expires, string? popKey)
    {
        if (popKey?.Contains('\0') == true) throw new SplException("invalid signature");
        var body = LegacyPayload(policy, merkleRoot, hashChainCommitment, sealed_, expires);
        return Utf8.GetBytes(string.Join("\0", "agent-safe-token", "0.3.0", body, popKey ?? ""));
    }

    private static SplException InvalidRequest() => new("request cannot be canonicalized");

    private static void Quote(StringBuilder output, string value)
    {
        if (value is null) throw InvalidRequest();
        output.Append('"');
        foreach (char c in value)
        {
            if (c is '"' or '\\') output.Append('\\').Append(c);
            else if (c < 32) output.Append("\\u").Append(((int)c).ToString("x4"));
            else output.Append(c);
        }
        output.Append('"');
    }

    private static void EncodeNode(StringBuilder output, Node node)
    {
        switch (node)
        {
            case Node.NilNode:
                output.Append("null");
                break;
            case Node.BoolNode b:
                output.Append(b.Value ? "true" : "false");
                break;
            case Node.StrNode s:
                Quote(output, s.Value);
                break;
            case Node.NumNode number:
                var n = number.Value;
                if (Math.Abs(n) > 9007199254740991L || n != Math.Truncate(n)) throw InvalidRequest();
                output.Append(((long)n).ToString(System.Globalization.CultureInfo.InvariantCulture));
                break;
            case Node.ListNode list when list.Items != null:
                output.Append('[');
                for (int i = 0; i < list.Items.Count; i++)
                {
                    if (i > 0) output.Append(',');
                    EncodeNode(output, list.Items[i]);
                }
                output.Append(']');
                break;
            default:
                throw InvalidRequest();
        }
    }

    public static byte[] CanonicalRequest(Dictionary<string, Node> req)
    {
        if (req is null) throw InvalidRequest();
        try
        {
            var keys = req.Keys.Select(key => (Name: key, Bytes: Utf8.GetBytes(key))).ToArray();
            Array.Sort(keys, (a, b) => a.Bytes.AsSpan().SequenceCompareTo(b.Bytes));
            var output = new StringBuilder("{");
            foreach (var key in keys)
            {
                if (output.Length > 1) output.Append(',');
                Quote(output, key.Name);
                output.Append(':');
                EncodeNode(output, req[key.Name]);
            }
            return Utf8.GetBytes(output.Append('}').ToString());
        }
        catch (EncoderFallbackException)
        {
            throw InvalidRequest();
        }
    }

    private static byte[] ProofDigest(byte[] payload, byte[] request, string challenge)
    {
        var text = string.Join("\0", "agent-safe-pop", "0.3.0", Crypto.Sha256Hex(payload),
                               Crypto.Sha256Hex(request), challenge);
        return Crypto.Sha256(Utf8.GetBytes(text));
    }

    private static bool CheckSignature(Func<byte[], byte[], byte[], bool> verify,
                                       byte[] message, string signature, string key)
    {
        if (signature is not { Length: 128 } || !ValidKey(key)) return false;
        try
        {
            var sig = Convert.FromHexString(signature);
            var pub = Convert.FromHexString(key);
            return sig.Length == 64 && pub.Length == 32 && verify(message, sig, pub);
        }
        catch (Exception)
        {
            return false;
        }
    }

    public static VerifyTokenResult VerifyToken(Token token, Env env, VerifyOptions options)
    {
        VerifyTokenResult Refuse(string error) => new(false, token?.Sealed ?? false, error);

        if (options?.TrustedKeys is not { Count: > 0 }) return Refuse("no trusted keys");
        if (token is null || token.Version is not ("0.3.0" or "0.2.0"))
            return Refuse("unsupported token version");
        var legacy = token.Version == "0.2.0";
        var holder = token.PoPKey;
        if (legacy)
        {
            if (!string.IsNullOrEmpty(holder)) return Refuse("legacy token names a holder");
            if (!options.AllowLegacyBearer) return Refuse("legacy token refused");
        }

        if (!ValidKey(token.PublicKey)) return Refuse("untrusted issuer key");
        var issuer = options.TrustedKeys.FirstOrDefault(key =>
            ValidKey(key) && string.Equals(key, token.PublicKey, StringComparison.OrdinalIgnoreCase));
        if (issuer is null) return Refuse("untrusted issuer key");

        var verify = options.Ed25519Verify;
#if AGENTSAFE_ED25519
        verify ??= static (message, signatureBytes, publicKey) =>
            Crypto.VerifyEd25519(message, Convert.ToHexString(signatureBytes), Convert.ToHexString(publicKey));
#endif
        if (verify is null) return Refuse("signature verification unavailable");
        byte[] payload;
        try
        {
            payload = legacy
                ? Utf8.GetBytes(LegacyPayload(token.Policy, token.MerkleRoot, token.HashChainCommitment,
                                             token.Sealed, token.Expires))
                : SigningPayload(token.Policy, token.MerkleRoot, token.HashChainCommitment,
                                 token.Sealed, token.Expires, holder);
        }
        catch (Exception ex) when (ex is SplException or EncoderFallbackException)
        {
            return Refuse("invalid signature");
        }
        if (!CheckSignature(verify, payload, token.Signature, issuer)) return Refuse("invalid signature");

        // Check expiration
        if (token.Expires != null)
        {
            if (DateTime.TryParse(token.Expires, out var exp) && DateTime.UtcNow > exp)
                return new VerifyTokenResult(false, token.Sealed, "token expired");
        }

        if (!string.IsNullOrEmpty(holder))
        {
            var signature = options.PresentationSignature;
            if (string.IsNullOrEmpty(signature)) return Refuse("PoP binding requires presentation signature");
            var challenge = options.Challenge;
            if (string.IsNullOrEmpty(challenge) || challenge.Contains('\0'))
                return Refuse("PoP binding requires challenge");
            try
            {
                Utf8.GetByteCount(challenge);
                var digest = ProofDigest(payload, CanonicalRequest(env.Req), challenge);
                if (!CheckSignature(verify, digest, signature, holder))
                    return Refuse("invalid presentation signature");
            }
            catch (EncoderFallbackException)
            {
                return Refuse("PoP binding requires challenge");
            }
            catch (SplException)
            {
                return Refuse("request cannot be canonicalized");
            }
            catch (System.Security.Cryptography.CryptographicException)
            {
                return Refuse("invalid presentation signature");
            }
        }

        var ast = Parser.Parse(token.Policy);
        var evaluator = new Evaluator(env);
        var result = evaluator.Eval(ast);
        return new VerifyTokenResult(result.IsTruthy(), token.Sealed, null);
    }
}

public record VerifyTokenResult(bool Allow, bool Sealed, string? Error);

public sealed class VerifyOptions
{
    public IReadOnlyList<string> TrustedKeys { get; set; } = Array.Empty<string>();
    public string? PresentationSignature { get; set; }
    public string? Challenge { get; set; }
    public bool AllowLegacyBearer { get; set; }

    /// <summary>Verify Ed25519 over (message, signature, publicKey).</summary>
    public Func<byte[], byte[], byte[], bool>? Ed25519Verify { get; set; }
}
