package io.agentsafe.spl;

import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;
import static org.junit.jupiter.api.Assertions.*;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Token format 0.3.0 (holder binding), tested against the shared vectors.
 *
 * Every expected value comes from examples/crypto/holder_binding_vectors.json,
 * which is generated from the public contract independently of this SDK, or is
 * stated directly by the contract. Nothing here is recorded from SDK output.
 *
 * Requests here are maps of SPL nodes, which have no map variant, so vector
 * cases whose request has an object below the top level (node_model false)
 * cannot be expressed and are left to the SDKs with JSON-shaped requests.
 */
class HolderBindingTest {

    static final String POLICY =
        "(and (= (get req \"action\") \"payments.create\") (<= (get req \"amount\") 5000))";

    // ------------------------------------------------------------------
    // Reading the vector file. No JSON library is on the classpath, so this
    // is a small reader for the JSON the generator writes.
    // Objects become Map, arrays List, numbers Double, null stays null.
    // ------------------------------------------------------------------

    static final class Json {
        private final String s;
        private int i;

        private Json(String s) { this.s = s; }

        static Object parse(String text) {
            Json p = new Json(text);
            Object v = p.value();
            p.ws();
            if (p.i != p.s.length()) throw new IllegalStateException("trailing JSON text at " + p.i);
            return v;
        }

        private void ws() {
            while (i < s.length() && " \t\r\n".indexOf(s.charAt(i)) >= 0) i++;
        }

        private void expect(String word) {
            if (!s.startsWith(word, i)) throw new IllegalStateException("expected " + word + " at " + i);
            i += word.length();
        }

        private Object value() {
            ws();
            char c = s.charAt(i);
            switch (c) {
                case '{': {
                    i++;
                    Map<String, Object> m = new LinkedHashMap<>();
                    ws();
                    if (s.charAt(i) == '}') { i++; return m; }
                    while (true) {
                        ws();
                        String k = string();
                        ws();
                        expect(":");
                        m.put(k, value());
                        ws();
                        char d = s.charAt(i++);
                        if (d == '}') return m;
                        if (d != ',') throw new IllegalStateException("expected , or } at " + (i - 1));
                    }
                }
                case '[': {
                    i++;
                    List<Object> l = new ArrayList<>();
                    ws();
                    if (s.charAt(i) == ']') { i++; return l; }
                    while (true) {
                        l.add(value());
                        ws();
                        char d = s.charAt(i++);
                        if (d == ']') return l;
                        if (d != ',') throw new IllegalStateException("expected , or ] at " + (i - 1));
                    }
                }
                case '"': return string();
                case 't': expect("true"); return Boolean.TRUE;
                case 'f': expect("false"); return Boolean.FALSE;
                case 'n': expect("null"); return null;
                default: {
                    int start = i;
                    while (i < s.length() && "+-.eE0123456789".indexOf(s.charAt(i)) >= 0) i++;
                    if (start == i) throw new IllegalStateException("unexpected character at " + i);
                    return Double.valueOf(s.substring(start, i));
                }
            }
        }

        private String string() {
            if (s.charAt(i) != '"') throw new IllegalStateException("expected string at " + i);
            i++;
            StringBuilder b = new StringBuilder();
            while (true) {
                char c = s.charAt(i++);
                if (c == '"') return b.toString();
                if (c != '\\') { b.append(c); continue; }
                char e = s.charAt(i++);
                switch (e) {
                    case '"': b.append('"'); break;
                    case '\\': b.append('\\'); break;
                    case '/': b.append('/'); break;
                    case 'b': b.append('\b'); break;
                    case 'f': b.append('\f'); break;
                    case 'n': b.append('\n'); break;
                    case 'r': b.append('\r'); break;
                    case 't': b.append('\t'); break;
                    case 'u':
                        b.append((char) Integer.parseInt(s.substring(i, i + 4), 16));
                        i += 4;
                        break;
                    default: throw new IllegalStateException("bad escape at " + (i - 1));
                }
            }
        }
    }

    static final Map<String, Object> VECTORS = loadVectors();

    @SuppressWarnings("unchecked")
    static Map<String, Object> loadVectors() {
        try {
            String text = Files.readString(
                Path.of("../../examples/crypto/holder_binding_vectors.json"), StandardCharsets.UTF_8);
            return (Map<String, Object>) Json.parse(text);
        } catch (java.io.IOException e) {
            throw new IllegalStateException("cannot read holder binding vectors", e);
        }
    }

    @SuppressWarnings("unchecked")
    static Map<String, Object> obj(Object o) { return (Map<String, Object>) o; }

    @SuppressWarnings("unchecked")
    static List<Map<String, Object>> cases(String list) {
        List<Map<String, Object>> l = (List<Map<String, Object>>) VECTORS.get(list);
        if (l == null || l.isEmpty()) throw new IllegalStateException(list + " is missing or empty");
        return l;
    }

    static String str(Map<String, Object> m, String key) { return (String) m.get(key); }

    static boolean flag(Map<String, Object> m, String key) { return Boolean.TRUE.equals(m.get(key)); }

    static Map<String, Object> key(String name) { return obj(obj(VECTORS.get("keys")).get(name)); }

    static Map<String, Object> verificationCase(String name) {
        for (Map<String, Object> c : cases("verification_cases")) {
            if (name.equals(c.get("name"))) return c;
        }
        throw new IllegalStateException("vector case " + name + " not found");
    }

    // ------------------------------------------------------------------
    // Turning vector data into SDK inputs
    // ------------------------------------------------------------------

    static Node toNode(Object v) {
        if (v == null) return Node.nil();
        if (v instanceof Boolean b) return Node.bool_(b);
        if (v instanceof Double d) return Node.num(d);
        if (v instanceof String s) return Node.str(s);
        if (v instanceof List<?> l) {
            List<Node> items = new ArrayList<>();
            for (Object item : l) items.add(toNode(item));
            return Node.list(items);
        }
        throw new IllegalArgumentException("a nested object cannot be expressed as an SPL node");
    }

    static Map<String, Node> request(Map<String, Object> c) {
        Map<String, Node> req = new HashMap<>();
        for (Map.Entry<String, Object> e : obj(Json.parse(str(c, "request_json"))).entrySet()) {
            req.put(e.getKey(), toNode(e.getValue()));
        }
        return req;
    }

    static boolean hasObject(Object v) {
        if (v instanceof Map<?, ?>) return true;
        if (v instanceof List<?> l) {
            for (Object item : l) if (hasObject(item)) return true;
        }
        return false;
    }

    /** True when the request can be expressed as a map of SPL nodes. */
    static boolean expressible(Map<String, Object> c) {
        for (Object v : obj(Json.parse(str(c, "request_json"))).values()) {
            if (hasObject(v)) return false;
        }
        return true;
    }

    /** Builds a token from its vector JSON by setting the public fields; absent members stay null. */
    static Token token(Object json) {
        Map<String, Object> m = obj(json);
        Token t = new Token();
        t.version = str(m, "version");
        t.policy = str(m, "policy");
        t.merkleRoot = str(m, "merkle_root");
        t.hashChainCommitment = str(m, "hash_chain_commitment");
        t.sealed = flag(m, "sealed");
        t.expires = str(m, "expires");
        t.publicKey = str(m, "public_key");
        t.signature = str(m, "signature");
        t.popKey = str(m, "pop_key");
        return t;
    }

    @SuppressWarnings("unchecked")
    static Token.VerifyOptions options(Map<String, Object> c) {
        Token.VerifyOptions o = new Token.VerifyOptions();
        // A null list in the vector file stays null: no list supplied.
        o.trustedKeys = (List<String>) c.get("trusted_keys");
        o.presentationSignature = str(c, "presentation_signature");
        o.challenge = str(c, "challenge");
        o.allowLegacyBearer = flag(c, "allow_legacy_bearer");
        return o;
    }

    static Token.VerifyOptions trusting(String publicKeyHex) {
        Token.VerifyOptions o = new Token.VerifyOptions();
        o.trustedKeys = List.of(publicKeyHex);
        return o;
    }

    /** What the caller sees: allowed, denied by policy (no error), or refused with an error. */
    record Outcome(boolean allow, String error) {}

    static Outcome verify(Token t, Map<String, Node> req, Token.VerifyOptions o) {
        Env env = new Env();
        env.req.putAll(req);
        try {
            return new Outcome(Token.verifyToken(t, env, o).allow(), null);
        } catch (SplException e) {
            return new Outcome(false, e.getMessage());
        }
    }

    static String hex(byte[] bytes) { return HexFormat.of().formatHex(bytes); }

    static Map<String, Node> single(String name, Node value) {
        Map<String, Node> req = new HashMap<>();
        req.put(name, value);
        return req;
    }

    static Map<String, Node> paymentRequest() {
        Map<String, Node> req = new HashMap<>();
        req.put("action", Node.str("payments.create"));
        req.put("amount", Node.num(1250));
        return req;
    }

    static List<DynamicTest> nonEmpty(List<DynamicTest> tests) {
        if (tests.isEmpty()) throw new IllegalStateException("no vector case was selected");
        return tests;
    }

    // ------------------------------------------------------------------
    // Contract section 2: the bytes the issuer signs
    // ------------------------------------------------------------------

    @TestFactory
    List<DynamicTest> signedTextMatchesVectors() {
        List<DynamicTest> tests = new ArrayList<>();
        for (Map<String, Object> c : cases("signed_text_cases")) {
            tests.add(DynamicTest.dynamicTest(str(c, "name"), () -> {
                byte[] got = Token.signingPayload(
                    str(c, "policy"), str(c, "merkle_root"), str(c, "hash_chain_commitment"),
                    flag(c, "sealed"), str(c, "expires"), str(c, "pop_key"));
                assertEquals(str(c, "expected_hex"), hex(got));
            }));
        }
        return nonEmpty(tests);
    }

    // ------------------------------------------------------------------
    // Contract section 5: canonical request bytes
    // ------------------------------------------------------------------

    @TestFactory
    List<DynamicTest> canonicalRequestMatchesVectors() {
        List<DynamicTest> tests = new ArrayList<>();
        for (Map<String, Object> c : cases("canonical_request_cases")) {
            if (!flag(c, "node_model")) continue;
            tests.add(DynamicTest.dynamicTest(str(c, "name"), () -> {
                byte[] got = Token.canonicalRequest(request(c));
                assertEquals(str(c, "expected_hex"), hex(got),
                    "canonical text was " + new String(got, StandardCharsets.UTF_8));
            }));
        }
        return nonEmpty(tests);
    }

    @TestFactory
    List<DynamicTest> canonicalRequestRejectsVectors() {
        List<DynamicTest> tests = new ArrayList<>();
        for (Map<String, Object> c : cases("canonical_request_rejections")) {
            if (!flag(c, "node_model")) continue;
            tests.add(DynamicTest.dynamicTest(str(c, "name"), () -> {
                Map<String, Node> req = request(c);
                assertThrows(SplException.class, () -> Token.canonicalRequest(req));
            }));
        }
        return nonEmpty(tests);
    }

    @Test void canonicalRequestRejectsNaN() {
        Map<String, Node> req = single("amount", Node.num(Double.NaN));
        assertThrows(SplException.class, () -> Token.canonicalRequest(req));
    }

    @Test void canonicalRequestRejectsPositiveInfinity() {
        Map<String, Node> req = single("amount", Node.num(Double.POSITIVE_INFINITY));
        assertThrows(SplException.class, () -> Token.canonicalRequest(req));
    }

    @Test void canonicalRequestRejectsNegativeInfinity() {
        Map<String, Node> req = single("amount", Node.num(Double.NEGATIVE_INFINITY));
        assertThrows(SplException.class, () -> Token.canonicalRequest(req));
    }

    @Test void canonicalRequestRejectsSymbol() {
        Map<String, Node> req = single("payee", Node.sym("tallis"));
        assertThrows(SplException.class, () -> Token.canonicalRequest(req));
    }

    @Test void canonicalRequestRejectsSymbolInsideList() {
        Map<String, Node> req = single("items",
            Node.list(List.of(Node.num(1), Node.list(List.of(Node.sym("tallis"))))));
        assertThrows(SplException.class, () -> Token.canonicalRequest(req));
    }

    @Test void canonicalRequestRejectsLoneSurrogateInValue() {
        Map<String, Node> req = single("payee", Node.str("Tallis \uD800 Freight"));
        assertThrows(SplException.class, () -> Token.canonicalRequest(req));
    }

    @Test void canonicalRequestRejectsLoneSurrogateInKey() {
        Map<String, Node> req = single("pay\uDC00ee", Node.str("Tallis Freight"));
        assertThrows(SplException.class, () -> Token.canonicalRequest(req));
    }

    @Test void canonicalRequestWritesNegativeZeroAsZero() {
        byte[] got = Token.canonicalRequest(single("n", Node.num(-0.0)));
        assertEquals("{\"n\":0}", new String(got, StandardCharsets.UTF_8));
    }

    @Test void canonicalRequestWritesNilAndBooleansAsJsonLiterals() {
        Map<String, Node> req = new HashMap<>();
        req.put("n", Node.nil());
        req.put("t", Node.bool_(true));
        req.put("f", Node.bool_(false));
        byte[] got = Token.canonicalRequest(req);
        assertEquals("{\"f\":false,\"n\":null,\"t\":true}", new String(got, StandardCharsets.UTF_8));
    }

    // ------------------------------------------------------------------
    // Contract section 6: the holder's presentation signature
    // ------------------------------------------------------------------

    @TestFactory
    List<DynamicTest> presentationSignatureMatchesVectors() {
        List<DynamicTest> tests = new ArrayList<>();
        for (Map<String, Object> c : cases("proof_cases")) {
            if (!flag(c, "node_model")) continue;
            tests.add(DynamicTest.dynamicTest(str(c, "name"), () -> {
                String got = Token.createPresentationSignature(
                    token(c.get("token")), str(c, "holder_seed_hex"), request(c), str(c, "challenge"));
                assertEquals(str(c, "expected_presentation_signature"), got);
            }));
        }
        return nonEmpty(tests);
    }

    @Test void proofCreationFailsWhenRequestCannotBeCanonicalized() {
        Map<String, Object> c = cases("proof_cases").get(0);
        Token t = token(c.get("token"));
        String seed = str(c, "holder_seed_hex");
        String challenge = str(c, "challenge");
        Map<String, Node> req = request(c);
        req.put("amount", Node.num(12.5));
        assertThrows(SplException.class,
            () -> Token.createPresentationSignature(t, seed, req, challenge));
    }

    // ------------------------------------------------------------------
    // Mint with the vector's issuer seed, prove with the holder seed, verify
    // with the issuer's public key as the only trusted key.
    // ------------------------------------------------------------------

    @TestFactory
    List<DynamicTest> mintProveVerifyRoundTripMatchesVectors() {
        List<DynamicTest> tests = new ArrayList<>();
        for (Map<String, Object> c : cases("proof_cases")) {
            if (!flag(c, "node_model")) continue;
            tests.add(DynamicTest.dynamicTest(str(c, "name"), () -> {
                Token want = token(c.get("token"));
                Token minted = Token.mint(want.policy, str(c, "issuer_seed_hex"), false, null, want.popKey);
                assertEquals("0.3.0", minted.version);
                assertEquals(want.popKey, minted.popKey);
                // Ed25519 is deterministic, so the issuer signature is fixed by the contract.
                assertEquals(want.signature, minted.signature);
                String proof = Token.createPresentationSignature(
                    minted, str(c, "holder_seed_hex"), request(c), str(c, "challenge"));
                assertEquals(str(c, "expected_presentation_signature"), proof);
                Token.VerifyOptions o = trusting(want.publicKey);
                o.presentationSignature = proof;
                o.challenge = str(c, "challenge");
                assertEquals(new Outcome(true, null), verify(minted, request(c), o));
            }));
        }
        return nonEmpty(tests);
    }

    @Test void mintedBearerTokenIsVersion030AndVerifies() {
        Map<String, Object> issuer = key("issuer_primary");
        Token minted = Token.mint(POLICY, str(issuer, "seed_hex"));
        assertEquals("0.3.0", minted.version);
        assertNull(minted.popKey);
        assertEquals(new Outcome(true, null),
            verify(minted, paymentRequest(), trusting(str(issuer, "public_key_hex"))));
    }

    @Test void mintedTokenIsRefusedByVerifierTrustingAnotherIssuer() {
        Token minted = Token.mint(POLICY, str(key("issuer_untrusted"), "seed_hex"));
        assertEquals(new Outcome(false, "untrusted issuer key"),
            verify(minted, paymentRequest(), trusting(str(key("issuer_primary"), "public_key_hex"))));
    }

    @Test void mintFailsWhenPolicyContainsNul() {
        String seed = str(key("issuer_primary"), "seed_hex");
        String policy = POLICY + "\0(or)";
        assertThrows(SplException.class, () -> Token.mint(policy, seed, false, null, null));
    }

    @Test void mintFailsWhenPopKeyContainsNul() {
        String seed = str(key("issuer_primary"), "seed_hex");
        String holder = str(key("holder"), "public_key_hex");
        String popKey = holder.substring(0, holder.length() - 1) + "\0";
        assertThrows(SplException.class, () -> Token.mint(POLICY, seed, false, null, popKey));
    }

    @Test void mintFailsWhenExpiresContainsNul() {
        String seed = str(key("issuer_primary"), "seed_hex");
        String expires = "2099-01-01T00:00:00Z\0";
        assertThrows(SplException.class, () -> Token.mint(POLICY, seed, false, expires, null));
    }

    // ------------------------------------------------------------------
    // Contract sections 1, 3, 4, 6 and 7: whole tokens and their outcomes
    // ------------------------------------------------------------------

    @TestFactory
    List<DynamicTest> verificationMatchesVectors() {
        List<DynamicTest> tests = new ArrayList<>();
        List<Map<String, Object>> all = cases("verification_cases");
        for (Map<String, Object> c : all) {
            if (!expressible(c)) continue;
            Map<String, Object> expected = obj(c.get("expected"));
            // A policy denial carries no error; a refusal carries exactly the contract string.
            Outcome want = new Outcome(flag(expected, "allow"), str(expected, "error"));
            tests.add(DynamicTest.dynamicTest(str(c, "name"), () ->
                assertEquals(want, verify(token(c.get("token")), request(c), options(c)))));
        }
        // Every verification request in the vector file is flat, so none is skipped.
        assertEquals(all.size(), tests.size());
        return nonEmpty(tests);
    }

    @Test void untouchedOptionsRefuseWithNoTrustedKeys() {
        // Hole 2: a verifier that is told nothing must not fall back to the
        // token's own public_key.
        Map<String, Object> c = verificationCase("bearer_valid");
        assertEquals(new Outcome(false, "no trusted keys"),
            verify(token(c.get("token")), request(c), new Token.VerifyOptions()));
    }

    @Test void holderBoundTokenRefusesNaNInRequest() {
        Map<String, Object> c = verificationCase("holder_valid");
        Map<String, Node> req = request(c);
        req.put("weight", Node.num(Double.NaN));
        assertEquals(new Outcome(false, "request cannot be canonicalized"),
            verify(token(c.get("token")), req, options(c)));
    }

    @Test void holderBoundTokenRefusesSymbolInRequest() {
        Map<String, Object> c = verificationCase("holder_valid");
        Map<String, Node> req = request(c);
        req.put("note", Node.sym("urgent"));
        assertEquals(new Outcome(false, "request cannot be canonicalized"),
            verify(token(c.get("token")), req, options(c)));
    }
}
