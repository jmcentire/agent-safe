package io.agentsafe.spl;

import java.security.*;
import java.security.interfaces.EdECPrivateKey;
import java.security.spec.NamedParameterSpec;
import java.security.spec.EdECPrivateKeySpec;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;

import static java.nio.charset.StandardCharsets.UTF_8;

/**
 * Token minting and verification for Agent-Safe capability tokens.
 */
public final class Token {
    public String version;
    public String policy;
    public String merkleRoot;
    public String hashChainCommitment;
    public boolean sealed;
    public String expires;
    public String publicKey;
    public String signature;
    public String popKey;

    /**
     * Generate an Ed25519 keypair.
     * @return [publicKeyHex, privateKeyHex]
     */
    public static String[] generateKeypair() {
        try {
            KeyPairGenerator kpg = KeyPairGenerator.getInstance("Ed25519");
            KeyPair kp = kpg.generateKeyPair();

            byte[] pubDer = kp.getPublic().getEncoded();
            byte[] pubRaw = new byte[32];
            System.arraycopy(pubDer, pubDer.length - 32, pubRaw, 0, 32);

            byte[] privDer = kp.getPrivate().getEncoded();
            byte[] privSeed = new byte[32];
            System.arraycopy(privDer, privDer.length - 32, privSeed, 0, 32);

            return new String[]{
                Crypto.bytesToHex(pubRaw),
                Crypto.bytesToHex(privSeed)
            };
        } catch (Exception e) {
            throw new SplException("Failed to generate keypair: " + e.getMessage());
        }
    }

    /**
     * Mint a signed capability token.
     */
    public static Token mint(String policy, String privateKeyHex) {
        return mint(policy, privateKeyHex, false, null);
    }

    public static final class VerifyOptions {
        public List<String> trustedKeys = new ArrayList<>();
        public String presentationSignature;
        public String challenge;
        public boolean allowLegacyBearer;
    }

    private static boolean validKey(String key) {
        return key != null && key.matches("[0-9a-fA-F]{64}");
    }

    private static boolean validSignature(String signature) {
        return signature != null && signature.matches("[0-9a-fA-F]{128}");
    }

    private static String field(String value) {
        if (value == null) return "";
        if (value.indexOf('\0') >= 0 || !UTF_8.newEncoder().canEncode(value)) {
            throw new SplException("invalid signature");
        }
        return value;
    }

    private static String legacyPayload(String policy, String merkleRoot, String hashChainCommitment,
                                        boolean sealed, String expires) {
        if (policy == null) throw new SplException("invalid signature");
        return String.join("\0", field(policy).strip(), field(merkleRoot),
                field(hashChainCommitment), sealed ? "1" : "0", field(expires));
    }

    public static byte[] signingPayload(String policy, String merkleRoot, String hashChainCommitment,
                                        boolean sealed, String expires, String popKey) {
        if (popKey != null && !popKey.isEmpty() && !validKey(popKey)) {
            throw new SplException("invalid signature");
        }
        String body = legacyPayload(policy, merkleRoot, hashChainCommitment, sealed, expires);
        return String.join("\0", "agent-safe-token", "0.3.0", body, field(popKey)).getBytes(UTF_8);
    }

    private static byte[] payload(Token t) {
        return signingPayload(t.policy, t.merkleRoot, t.hashChainCommitment, t.sealed, t.expires, t.popKey);
    }

    private static byte[] seedBytes(String hex) {
        if (!validKey(hex)) throw new SplException("invalid private key");
        return Crypto.hexToBytes(hex);
    }

    // The JDK Ed25519 generator requests a 32-byte seed. Supply it once,
    // then check that the provider used exactly the supplied private key.
    private static KeyPair issuerPair(byte[] issuerSeed) throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("Ed25519");
        generator.initialize(NamedParameterSpec.ED25519, new SecureRandom() {
            private boolean used;

            @Override
            public void nextBytes(byte[] output) {
                if (used || output.length != issuerSeed.length) {
                    throw new SplException("unsupported Ed25519 seed format");
                }
                used = true;
                System.arraycopy(issuerSeed, 0, output, 0, issuerSeed.length);
            }
        });
        KeyPair pair = generator.generateKeyPair();
        if (!(pair.getPrivate() instanceof EdECPrivateKey key)
                || !MessageDigest.isEqual(issuerSeed, key.getBytes().orElseThrow())) {
            throw new SplException("invalid private key");
        }
        return pair;
    }

    private static String sign(PrivateKey key, byte[] message) throws GeneralSecurityException {
        Signature signer = Signature.getInstance("Ed25519");
        signer.initSign(key);
        signer.update(message);
        return Crypto.bytesToHex(signer.sign());
    }

    public static Token mint(String policy, String privateKeyHex, boolean sealed, String expires) {
        return mint(policy, privateKeyHex, sealed, expires, null);
    }

    public static Token mint(String policy, String privateKeyHex, boolean sealed, String expires, String popKey) {
        byte[] message = signingPayload(policy, null, null, sealed, expires, popKey);
        try {
            KeyPair pair = issuerPair(seedBytes(privateKeyHex));
            byte[] encoded = pair.getPublic().getEncoded();
            Token t = new Token();
            t.version = "0.3.0";
            t.policy = policy.strip();
            t.sealed = sealed;
            t.expires = expires;
            t.popKey = popKey;
            t.publicKey = Crypto.bytesToHex(Arrays.copyOfRange(encoded, encoded.length - 32, encoded.length));
            t.signature = sign(pair.getPrivate(), message);
            return t;
        } catch (GeneralSecurityException e) {
            throw new SplException("Failed to mint token: " + e.getMessage());
        }
    }

    private static SplException invalidRequest() {
        return new SplException("request cannot be canonicalized");
    }

    private static void quote(StringBuilder out, String value) {
        if (value == null || !UTF_8.newEncoder().canEncode(value)) throw invalidRequest();
        out.append('"');
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c == '"' || c == '\\') out.append('\\').append(c);
            else if (c < 32) out.append(String.format("\\u%04x", (int) c));
            else out.append(c);
        }
        out.append('"');
    }

    private static void encodeNode(StringBuilder out, Node node) {
        switch (node) {
            case Node.NilNode nil -> out.append("null");
            case Node.BoolNode b -> out.append(b.value());
            case Node.StrNode s -> quote(out, s.value());
            case Node.NumNode num -> {
                double n = num.value();
                if (Math.abs(n) > 9007199254740991L || n != Math.rint(n)) throw invalidRequest();
                out.append((long) n);
            }
            case Node.ListNode list -> {
                if (list.items() == null) throw invalidRequest();
                out.append('[');
                boolean first = true;
                for (Node item : list.items()) {
                    if (!first) out.append(',');
                    encodeNode(out, item);
                    first = false;
                }
                out.append(']');
            }
            case null, default -> throw invalidRequest();
        }
    }

    public static byte[] canonicalRequest(Map<String, Node> req) {
        if (req == null) throw invalidRequest();
        List<String> keys = new ArrayList<>(req.keySet());
        if (keys.contains(null)) throw invalidRequest();
        keys.sort((a, b) -> Arrays.compareUnsigned(a.getBytes(UTF_8), b.getBytes(UTF_8)));
        StringBuilder out = new StringBuilder("{");
        for (String key : keys) {
            if (out.length() > 1) out.append(',');
            quote(out, key);
            out.append(':');
            encodeNode(out, req.get(key));
        }
        return out.append('}').toString().getBytes(UTF_8);
    }

    private static byte[] proofDigest(byte[] message, Map<String, Node> req, String challenge) {
        if (challenge == null || challenge.isEmpty() || challenge.indexOf('\0') >= 0
                || !UTF_8.newEncoder().canEncode(challenge)) {
            throw new SplException("PoP binding requires challenge");
        }
        byte[] request = canonicalRequest(req);
        try {
            String text = String.join("\0", "agent-safe-pop", "0.3.0",
                    Crypto.sha256Hex(message), Crypto.sha256Hex(request), challenge);
            return Crypto.sha256(text.getBytes(UTF_8));
        } catch (RuntimeException e) {
            throw new SplException("invalid presentation signature");
        }
    }

    public static String createPresentationSignature(Token t, String agentPrivateKeyHex,
                                                     Map<String, Node> req, String challenge) {
        byte[] digest = proofDigest(payload(t), req, challenge);
        try {
            var spec = new EdECPrivateKeySpec(NamedParameterSpec.ED25519, seedBytes(agentPrivateKeyHex));
            return sign(KeyFactory.getInstance("Ed25519").generatePrivate(spec), digest);
        } catch (GeneralSecurityException e) {
            throw new SplException("Failed to create presentation signature: " + e.getMessage());
        }
    }

    public static Verifier.Result verifyToken(Token t, Env env, VerifyOptions opts) {
        if (opts == null || opts.trustedKeys == null || opts.trustedKeys.isEmpty()) {
            throw new SplException("no trusted keys");
        }
        boolean legacy = t != null && "0.2.0".equals(t.version);
        if (t == null || (!legacy && !"0.3.0".equals(t.version))) {
            throw new SplException("unsupported token version");
        }
        boolean hasHolder = t.popKey != null && !t.popKey.isEmpty();
        if (legacy) {
            if (hasHolder) throw new SplException("legacy token names a holder");
            if (!opts.allowLegacyBearer) throw new SplException("legacy token refused");
        }

        if (!validKey(t.publicKey)) throw new SplException("untrusted issuer key");
        String issuer = opts.trustedKeys.stream()
                .filter(key -> validKey(key) && key.equalsIgnoreCase(t.publicKey))
                .findFirst().orElseThrow(() -> new SplException("untrusted issuer key"));
        byte[] message = legacy
                ? legacyPayload(t.policy, t.merkleRoot, t.hashChainCommitment, t.sealed, t.expires).getBytes(UTF_8)
                : payload(t);
        if (!validSignature(t.signature) || !Crypto.verifyEd25519(message, t.signature, issuer)) {
            throw new SplException("invalid signature");
        }

        if (hasHolder) {
            String proof = opts.presentationSignature;
            if (proof == null || proof.isEmpty()) {
                throw new SplException("PoP binding requires presentation signature");
            }
            byte[] digest = proofDigest(message, env.req, opts.challenge);
            if (!validSignature(proof) || !Crypto.verifyEd25519(digest, proof, t.popKey)) {
                throw new SplException("invalid presentation signature");
            }
        }

        // Parse and evaluate
        Node ast = Parser.parse(t.policy);
        return Verifier.verify(ast, env);
    }
}
