package com.ws.wsAgenticSecurityGateway.protocol.a2a.capability;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.json.JsonMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.ECDSAVerifier;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.KeyOperation;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.OctetKeyPair;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.util.Base64URL;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.pin.Rfc8785;
import com.ws.wsAgenticSecurityGateway.protocol.a2a.capability.pin.A2aDefinitions;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.text.ParseException;
import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Date;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Pattern;

/**
 * Checks an agent card's signatures (engine plan section 19, Step 40; A2A 1.0, section 8.4): JWS (RFC 7515) over the
 * card in the JSON Canonicalization Scheme (RFC 8785), the {@code signatures} member left out. Four outcomes, see
 * {@link CardSignature}: only a bad signature blocks the card's skills.
 *
 * <p><b>What a signature must be.</b> Its protected header names the algorithm and the key ({@code alg}, {@code kid}).
 * Accepted algorithms: RS256/384/512, PS256/384/512, ES256/384/512 and EdDSA (Ed25519); never "none", never a shared
 * secret. A header that marks anything critical ({@code crit}) or unencoded ({@code b64}) isn't accepted. Only the
 * protected header counts: the unprotected one is ignored. The key comes from {@link AgentCardSigningKeys}, never from
 * the signature itself. A key must be meant for signing (its {@code use} and {@code key_ops}, when set), fit the
 * algorithm (its {@code alg} when set, its type and curve), be in date (its {@code exp} and {@code nbf}, when set), and
 * an RSA key must have at least 2048 bits. At most {@value #MOST_SIGNATURES} signatures are checked.
 *
 * <p><b>What is signed.</b> The card as served, without its signatures. The spec has signers leave out members that
 * hold a default value, and a verifier can't know which of the card's members the signer set on purpose, so the card
 * is also tried with its empty members (null, "", [] and {}) left out, and then with false and 0 left out too: each
 * leaves the card's meaning as it is.
 *
 * <p><b>Older cards.</b> Signers before A2A 1.0, such as a2a-sdk 0.3.x, signed another JSON form (with Python's
 * escapes and the SDK's defaults dropped), so a card that declares no 1.0 interface and fails the check reads as can't
 * be verified, never as bad. A card that names a member twice can't match any signature: bad for a 1.0 card with a
 * trusted key, can't be verified otherwise.
 */
@Component
@Slf4j
public class AgentCardSignatureVerifier {

    static final Set<JWSAlgorithm> ALLOWED = Set.of(JWSAlgorithm.RS256, JWSAlgorithm.RS384, JWSAlgorithm.RS512,
            JWSAlgorithm.PS256, JWSAlgorithm.PS384, JWSAlgorithm.PS512, JWSAlgorithm.ES256, JWSAlgorithm.ES384,
            JWSAlgorithm.ES512, JWSAlgorithm.EdDSA);
    static final int MOST_SIGNATURES = 8;
    static final int MOST_HEADER_CHARS = 4096;
    static final int MOST_SIGNATURE_CHARS = 2048;
    static final int RSA_LEAST_BITS = 2048;

    static final String VERIFIED = "Signed with key '%s', which the gateway trusts, and the card matches its signature.";
    static final String BAD = "The card doesn't match its signature by key '%s': it was changed after it was signed, "
            + "or someone else signed it under that key's name.";
    static final String BAD_NAMES_REPEATED = "The card is signed but names a member twice, so it can't match its "
            + "signature.";
    static final String OLDER_FORM = "The card is signed in the form used before A2A 1.0, which the gateway can't check "
            + "strictly, so it's treated as unsigned.";
    static final String OLDER_NAMES_REPEATED = "The card names a member twice, so its signature can't be checked; it's "
            + "treated as unsigned.";
    static final String UNREADABLE = "The card's signatures can't be read.";
    static final String ALGORITHM = "The card is signed with an algorithm the gateway doesn't accept (%s).";
    static final String NO_KEY_ID = "The signature doesn't name its key.";
    static final String EXTENSIONS = "The signature uses extensions the gateway doesn't support.";
    static final String NOT_FOR_SIGNING = "The signer's key isn't meant for signing.";
    static final String KEY_DOESNT_FIT = "The signer's key doesn't fit the algorithm the card is signed with.";
    static final String KEY_TOO_WEAK = "The signer's key is too weak (RSA keys need at least 2048 bits).";
    static final String KEY_EXPIRED = "The signer's key has expired.";
    static final String KEY_NOT_YET = "The signer's key isn't valid yet.";

    private static final Pattern BASE64URL = Pattern.compile("[A-Za-z0-9_-]+");
    private static final ObjectMapper PLAIN = JsonMapper.builder().build();
    /** The DER prefix of an Ed25519 public key (RFC 8410), before its 32 bytes. */
    private static final byte[] ED25519_PREFIX = {0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21,
            0x00};

    private enum Kind { VERIFIED, MISMATCH, PROBLEM }

    private record Check(Kind kind, String reason, String kid, String alg, String thumbprint) {
        static Check problem(String reason, String kid, String alg) {
            return new Check(Kind.PROBLEM, reason, kid, alg, null);
        }
    }

    private final AgentCardSigningKeys keys;
    private final Clock clock;

    @Autowired
    public AgentCardSignatureVerifier(AgentCardSigningKeys keys) {
        this(keys, Clock.systemUTC());
    }

    AgentCardSignatureVerifier(AgentCardSigningKeys keys, Clock clock) {
        this.keys = keys;
        this.clock = clock;
    }

    /** Checks a card's raw text as fetched. A card that can't be read at all can't be checked. Never throws. */
    public CardSignature verify(String rawCard) {
        try {
            return verify(A2aDefinitions.read(rawCard), false);
        } catch (A2aDefinitions.NamesRepeated e) {
            try {
                JsonNode lenient = PLAIN.readTree(rawCard);
                return lenient != null && lenient.isObject() ? verify((ObjectNode) lenient, true)
                        : CardSignature.unverifiable(UNREADABLE, null, null);
            } catch (JsonProcessingException e2) {
                return CardSignature.unverifiable(UNREADABLE, null, null);
            }
        } catch (RuntimeException e) {
            return CardSignature.unverifiable(UNREADABLE, null, null);
        }
    }

    /**
     * Checks a card already read: {@code namesRepeated} when some object in its text names a member twice (then the
     * tree holds only the last of them, and no signature can match). Never throws.
     */
    public CardSignature verify(ObjectNode card, boolean namesRepeated) {
        try {
            return check(card, namesRepeated);
        } catch (RuntimeException e) {
            log.warn("An agent card's signature couldn't be checked: {}", e.getClass().getSimpleName());
            return CardSignature.unverifiable(UNREADABLE, null, null);
        }
    }

    private CardSignature check(ObjectNode card, boolean namesRepeated) {
        JsonNode signatures = card == null ? null : card.get("signatures");
        if (signatures == null || signatures.isNull() || (signatures.isArray() && signatures.isEmpty())) {
            return CardSignature.unsigned();
        }
        if (!signatures.isArray()) {
            return CardSignature.unverifiable(UNREADABLE, null, null);
        }
        boolean strict = majorVersion(card) >= 1;
        List<byte[]> payloads = namesRepeated ? List.of() : payloads(card);
        Set<String> signedBy = new TreeSet<>();
        Check verified = null;
        Check mismatch = null;
        Check problem = null;
        int n = 0;
        for (JsonNode signature : signatures) {
            if (n++ >= MOST_SIGNATURES) {
                break;
            }
            Check c = checkOne(signature, payloads);
            switch (c.kind()) {
                case VERIFIED -> {
                    signedBy.add(c.thumbprint());
                    if (verified == null) {
                        verified = c;
                    }
                }
                case MISMATCH -> {
                    if (mismatch == null) {
                        mismatch = c;
                    }
                }
                default -> {
                    if (problem == null) {
                        problem = c;
                    }
                }
            }
        }
        if (verified != null) {
            return new CardSignature(CardSignature.Status.VERIFIED, String.format(VERIFIED, cut(verified.kid())),
                    verified.kid(), verified.alg(), new ArrayList<>(signedBy));
        }
        if (mismatch != null) {
            if (strict) {
                return new CardSignature(CardSignature.Status.BAD, namesRepeated ? BAD_NAMES_REPEATED
                        : String.format(BAD, cut(mismatch.kid())), mismatch.kid(), mismatch.alg(), List.of());
            }
            return CardSignature.unverifiable(namesRepeated ? OLDER_NAMES_REPEATED : OLDER_FORM, mismatch.kid(),
                    mismatch.alg());
        }
        if (problem != null) {
            return CardSignature.unverifiable(problem.reason(), problem.kid(), problem.alg());
        }
        return CardSignature.unverifiable(UNREADABLE, null, null);
    }

    private Check checkOne(JsonNode signature, List<byte[]> payloads) {
        JsonNode protectedPart = signature == null ? null : signature.get("protected");
        JsonNode signaturePart = signature == null ? null : signature.get("signature");
        if (!base64url(protectedPart, MOST_HEADER_CHARS) || !base64url(signaturePart, MOST_SIGNATURE_CHARS)) {
            return Check.problem(UNREADABLE, null, null);
        }
        String protectedText = protectedPart.textValue();
        JWSHeader header;
        try {
            header = JWSHeader.parse(new Base64URL(protectedText));
        } catch (ParseException | RuntimeException e) {
            return Check.problem(UNREADABLE, null, null);
        }
        String alg = header.getAlgorithm() == null ? null : cut(header.getAlgorithm().getName());
        String kid = header.getKeyID();
        if (!ALLOWED.contains(header.getAlgorithm())) {
            return Check.problem(String.format(ALGORITHM, alg), kid, alg);
        }
        if (kid == null || kid.isEmpty()) {
            return Check.problem(NO_KEY_ID, null, alg);
        }
        if ((header.getCriticalParams() != null && !header.getCriticalParams().isEmpty())
                || !header.isBase64URLEncodePayload() || namesExtension(protectedText)) {
            return Check.problem(EXTENSIONS, kid, alg);
        }
        AgentCardSigningKeys.Found found = keys.find(kid, header.getJWKURL());
        if (!found.any()) {
            return Check.problem(found.problem(), kid, alg);
        }
        byte[] signatureBytes = new Base64URL(signaturePart.textValue()).decode();
        String unfit = null;
        boolean tried = false;
        for (JWK key : found.keys()) {
            String why = unfit(key, header.getAlgorithm());
            if (why != null) {
                unfit = unfit == null ? why : unfit;
                continue;
            }
            tried = true;
            for (byte[] payload : payloads) {
                byte[] input = (protectedText + "." + Base64URL.encode(payload)).getBytes(StandardCharsets.US_ASCII);
                if (verifies(key, header, input, signaturePart.textValue(), signatureBytes)) {
                    return new Check(Kind.VERIFIED, null, kid, alg, thumbprint(key));
                }
            }
        }
        return tried ? new Check(Kind.MISMATCH, null, kid, alg, null) : Check.problem(unfit, kid, alg);
    }

    /** Why a key can't check a signature of this algorithm, or null when it can. */
    String unfit(JWK key, JWSAlgorithm alg) {
        if (key.getKeyUse() != null && !KeyUse.SIGNATURE.equals(key.getKeyUse())) {
            return NOT_FOR_SIGNING;
        }
        if (key.getKeyOperations() != null && !key.getKeyOperations().contains(KeyOperation.VERIFY)) {
            return NOT_FOR_SIGNING;
        }
        if (key.getAlgorithm() != null && !key.getAlgorithm().getName().equals(alg.getName())) {
            return KEY_DOESNT_FIT;
        }
        Instant now = clock.instant();
        Date exp = key.getExpirationTime();
        if (exp != null && !now.isBefore(exp.toInstant())) {
            return KEY_EXPIRED;
        }
        Date nbf = key.getNotBeforeTime();
        if (nbf != null && now.isBefore(nbf.toInstant())) {
            return KEY_NOT_YET;
        }
        if (JWSAlgorithm.Family.RSA.contains(alg)) {
            if (!(key instanceof RSAKey rsa)) {
                return KEY_DOESNT_FIT;
            }
            return rsa.size() < RSA_LEAST_BITS ? KEY_TOO_WEAK : null;
        }
        if (JWSAlgorithm.Family.EC.contains(alg)) {
            if (!(key instanceof ECKey ec)) {
                return KEY_DOESNT_FIT;
            }
            Curve want = JWSAlgorithm.ES256.equals(alg) ? Curve.P_256
                    : JWSAlgorithm.ES384.equals(alg) ? Curve.P_384 : Curve.P_521;
            return want.equals(ec.getCurve()) ? null : KEY_DOESNT_FIT;
        }
        if (JWSAlgorithm.EdDSA.equals(alg)) {
            return key instanceof OctetKeyPair okp && Curve.Ed25519.equals(okp.getCurve()) ? null : KEY_DOESNT_FIT;
        }
        return KEY_DOESNT_FIT;
    }

    private static boolean verifies(JWK key, JWSHeader header, byte[] input, String signatureText, byte[] signature) {
        try {
            if (key instanceof RSAKey rsa) {
                return new RSASSAVerifier(rsa).verify(header, input, new Base64URL(signatureText));
            }
            if (key instanceof ECKey ec) {
                return new ECDSAVerifier(ec).verify(header, input, new Base64URL(signatureText));
            }
            if (key instanceof OctetKeyPair okp) {
                return ed25519(okp, input, signature);
            }
        } catch (JOSEException | GeneralSecurityException | RuntimeException e) {
            return false;
        }
        return false;
    }

    /** EdDSA with Ed25519, by the platform's own provider. */
    static boolean ed25519(OctetKeyPair okp, byte[] input, byte[] signature) throws GeneralSecurityException {
        byte[] x = okp.getX() == null ? new byte[0] : okp.getX().decode();
        if (x.length != 32 || signature.length != 64) {
            return false;
        }
        byte[] der = Arrays.copyOf(ED25519_PREFIX, ED25519_PREFIX.length + 32);
        System.arraycopy(x, 0, der, ED25519_PREFIX.length, 32);
        PublicKey publicKey = KeyFactory.getInstance("Ed25519").generatePublic(new X509EncodedKeySpec(der));
        Signature verifier = Signature.getInstance("Ed25519");
        verifier.initVerify(publicKey);
        verifier.update(input);
        return verifier.verify(signature);
    }

    private static String thumbprint(JWK key) {
        try {
            return key.computeThumbprint().toString();
        } catch (JOSEException e) {
            throw new IllegalStateException("A trusted key has no thumbprint", e);
        }
    }

    /**
     * What may have been signed: the card without its signatures, as served; then with its empty members left out;
     * then with false and 0 left out too. Each in the standard form (RFC 8785), each once.
     */
    static List<byte[]> payloads(ObjectNode card) {
        ObjectNode served = card.deepCopy();
        served.remove("signatures");
        ObjectNode noEmpty = served.deepCopy();
        prune(noEmpty, false);
        ObjectNode noDefault = served.deepCopy();
        prune(noDefault, true);
        Map<String, byte[]> distinct = new LinkedHashMap<>();
        for (ObjectNode candidate : List.of(served, noEmpty, noDefault)) {
            try {
                byte[] bytes = Rfc8785.bytes(candidate);
                distinct.putIfAbsent(new String(bytes, StandardCharsets.UTF_8), bytes);
            } catch (RuntimeException e) {
                // a value the standard form can't write: no signature can be over this candidate
            }
        }
        return List.copyOf(distinct.values());
    }

    private static void prune(JsonNode node, boolean defaults) {
        if (node.isObject()) {
            for (Iterator<Map.Entry<String, JsonNode>> it = node.fields(); it.hasNext(); ) {
                JsonNode value = it.next().getValue();
                prune(value, defaults);
                if (removable(value, defaults)) {
                    it.remove();
                }
            }
        } else if (node.isArray()) {
            for (JsonNode element : node) {
                prune(element, defaults);
            }
        }
    }

    private static boolean removable(JsonNode v, boolean defaults) {
        if (v.isNull() || (v.isTextual() && v.textValue().isEmpty()) || (v.isContainerNode() && v.isEmpty())) {
            return true;
        }
        return defaults && ((v.isBoolean() && !v.booleanValue()) || (v.isNumber() && v.asDouble() == 0.0));
    }

    /** The highest major protocol version the card declares: its own and each interface's (0 when none). */
    static int majorVersion(JsonNode card) {
        int major = major(card.get("protocolVersion"));
        JsonNode interfaces = card.get("supportedInterfaces");
        if (interfaces != null && interfaces.isArray()) {
            for (JsonNode i : interfaces) {
                major = Math.max(major, major(i == null ? null : i.get("protocolVersion")));
            }
        }
        return major;
    }

    private static int major(JsonNode version) {
        if (version == null || !version.isTextual()) {
            return 0;
        }
        String s = version.textValue().trim();
        int end = 0;
        while (end < s.length() && end < 6 && Character.isDigit(s.charAt(end))) {
            end++;
        }
        return end == 0 ? 0 : Integer.parseInt(s.substring(0, end));
    }

    /** Whether the protected header, as written, names "crit" or "b64" (whatever value it gives them). */
    private static boolean namesExtension(String protectedText) {
        try {
            JsonNode h = PLAIN.readTree(new Base64URL(protectedText).decodeToString());
            return h == null || !h.isObject() || h.has("crit") || h.has("b64");
        } catch (JsonProcessingException | RuntimeException e) {
            return true;
        }
    }

    private static boolean base64url(JsonNode value, int most) {
        return value != null && value.isTextual() && !value.textValue().isEmpty() && value.textValue().length() <= most
                && BASE64URL.matcher(value.textValue()).matches();
    }

    private static String cut(String s) {
        return s == null ? null : s.length() > 64 ? s.substring(0, 64) + "..." : s;
    }
}
