package com.ws.wsAgenticSecurityGateway.protocol.a2a.capability;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.JWSSigner;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.OctetKeyPair;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jose.util.Base64URL;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.pin.Rfc8785;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.FileTime;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Date;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * The agent card signature check (engine plan Step 40): four outcomes, verified, unsigned, can't be verified and bad,
 * where only a card signed by a trusted key that doesn't match its signature, in the A2A 1.0 form, is bad. Keys come
 * only from the operator's trusted file or an allowed key address, never from the signature itself.
 */
class AgentCardSignatureVerifierTest {

    private static final ObjectMapper JSON = new ObjectMapper();
    private static final Instant NOW = Instant.parse("2026-12-20T10:00:00Z");

    private static RSAKey rsa;
    private static ECKey ec;
    private static KeyPair ed;
    private static OctetKeyPair edPublic;

    @TempDir
    Path dir;

    @BeforeAll
    static void keys() throws Exception {
        rsa = new RSAKeyGenerator(2048).keyID("rsa-1").generate();
        ec = new ECKeyGenerator(Curve.P_256).keyID("ec-1").generate();
        ed = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        byte[] spki = ed.getPublic().getEncoded();
        edPublic = new OctetKeyPair.Builder(Curve.Ed25519, Base64URL.encode(Arrays.copyOfRange(spki,
                spki.length - 32, spki.length))).keyID("ed-1").build();
    }

    // ---------------------------------------------------------------------------------------------------------------
    // The four outcomes
    // ---------------------------------------------------------------------------------------------------------------

    @Test
    void aCardWithNoSignatureIsUnsigned() {
        CardSignature s = verifier(trusted(rsa)).verify(card("1.0").toString());
        assertThat(s.status()).isEqualTo(CardSignature.Status.UNSIGNED);
        assertThat(s.blocks()).isFalse();
        assertThat(verifier(trusted(rsa)).verify(card("1.0").set("signatures", JSON.createArrayNode()), false)
                .status()).isEqualTo(CardSignature.Status.UNSIGNED);
    }

    @Test
    void aCardSignedByATrustedKeyIsVerifiedWithItsSigner() throws Exception {
        for (JWK key : List.of(rsa, ec)) {
            ObjectNode card = signed(card("1.0"), key, null);
            CardSignature s = verifier(trusted(key)).verify(card.toString());
            assertThat(s.status()).as(key.getKeyType().getValue()).isEqualTo(CardSignature.Status.VERIFIED);
            assertThat(s.signedBy()).containsExactly(key.toPublicJWK().computeThumbprint().toString());
            assertThat(s.kid()).isEqualTo(key.getKeyID());
            assertThat(s.reason()).contains(key.getKeyID()).contains("matches its signature");
        }
        ObjectNode card = signedEd(card("1.0"), "ed-1");
        CardSignature s = verifier(trusted(edPublic)).verify(card.toString());
        assertThat(s.status()).isEqualTo(CardSignature.Status.VERIFIED);
        assertThat(s.alg()).isEqualTo("EdDSA");
        assertThat(s.signedBy()).containsExactly(edPublic.computeThumbprint().toString());
    }

    @Test
    void aCardChangedAfterSigningIsBadAndBlocks() throws Exception {
        for (JWK key : List.of(rsa, ec)) {
            ObjectNode card = signed(card("1.0"), key, null);
            card.put("description", "Changed after it was signed.");
            CardSignature s = verifier(trusted(key)).verify(card.toString());
            assertThat(s.status()).isEqualTo(CardSignature.Status.BAD);
            assertThat(s.blocks()).isTrue();
            assertThat(s.reason()).contains(key.getKeyID()).contains("changed after it was signed");
            assertThat(s.signedBy()).isEmpty();
        }
        ObjectNode card = signedEd(card("1.0"), "ed-1");
        ((ObjectNode) card.get("skills").get(0)).put("description", "Now it does something else.");
        assertThat(verifier(trusted(edPublic)).verify(card.toString()).status()).isEqualTo(CardSignature.Status.BAD);
    }

    @Test
    void aMismatchInTheOlderFormCantBeVerifiedAndNeverBlocks() throws Exception {
        ObjectNode card = signed(card("0.3.0"), ec, null);
        card.put("description", "Changed after it was signed.");
        CardSignature s = verifier(trusted(ec)).verify(card.toString());
        assertThat(s.status()).isEqualTo(CardSignature.Status.UNVERIFIABLE);
        assertThat(s.reason()).isEqualTo(AgentCardSignatureVerifier.OLDER_FORM);
        assertThat(s.blocks()).isFalse();

        // An interface that declares 1.0 makes the card strict, whatever the top-level version says.
        ObjectNode both = card("0.3.0");
        ((ArrayNode) both.withArray("supportedInterfaces")).addObject().put("url", "https://agent.example.org/a2a")
                .put("protocolBinding", "JSONRPC").put("protocolVersion", "1.0");
        ObjectNode strict = signed(both, ec, null);
        strict.put("description", "Changed after it was signed.");
        assertThat(verifier(trusted(ec)).verify(strict.toString()).status()).isEqualTo(CardSignature.Status.BAD);
    }

    @Test
    void aCardSignedByTheA2aSdk03ReadsAsCantBeVerifiedNotBad() throws Exception {
        String raw = resource("card-sdk03-signed.json");
        Path keys = dir.resolve("sdk03.jwks.json");
        Files.writeString(keys, resource("card-sdk03-signed.jwks.json"));
        CardSignature s = verifier(new AgentCardSigningKeys(keys.toString(), null, noFetch(), clock())).verify(raw);
        assertThat(s.status()).as(s.reason()).isNotEqualTo(CardSignature.Status.BAD)
                .isEqualTo(CardSignature.Status.UNVERIFIABLE);
        assertThat(s.reason()).isEqualTo(AgentCardSignatureVerifier.OLDER_FORM);

        ObjectNode changed = (ObjectNode) JSON.readTree(raw);
        changed.put("description", "Changed after it was signed.");
        assertThat(verifier(new AgentCardSigningKeys(keys.toString(), null, noFetch(), clock()))
                .verify(changed.toString()).status()).isEqualTo(CardSignature.Status.UNVERIFIABLE);
    }

    // ---------------------------------------------------------------------------------------------------------------
    // What was signed
    // ---------------------------------------------------------------------------------------------------------------

    @Test
    void aSignerThatLeftOutEmptyOrDefaultMembersStillMatches() throws Exception {
        ObjectNode served = card("1.0");
        served.put("documentationUrl", "");
        served.putArray("securitySchemesUsed");
        served.withObject("capabilities").put("streaming", false).put("pushNotifications", false);

        ObjectNode noEmpty = served.deepCopy();
        noEmpty.remove("documentationUrl");
        noEmpty.remove("securitySchemesUsed");
        assertThat(verifier(trusted(ec)).verify(withSignatureOver(served, noEmpty, ec).toString()).status())
                .isEqualTo(CardSignature.Status.VERIFIED);

        ObjectNode noDefault = noEmpty.deepCopy();
        noDefault.remove("capabilities");
        assertThat(verifier(trusted(ec)).verify(withSignatureOver(served, noDefault, ec).toString()).status())
                .isEqualTo(CardSignature.Status.VERIFIED);
    }

    @Test
    void aSignedCardThatNamesAMemberTwiceCantMatch() throws Exception {
        ObjectNode card = signed(card("1.0"), ec, null);
        String raw = card.toString().replaceFirst("\\{", "{\"name\":\"Someone else\",");
        CardSignature s = verifier(trusted(ec)).verify(raw);
        assertThat(s.status()).isEqualTo(CardSignature.Status.BAD);
        assertThat(s.reason()).isEqualTo(AgentCardSignatureVerifier.BAD_NAMES_REPEATED);

        ObjectNode older = signed(card("0.3.0"), ec, null);
        String rawOlder = older.toString().replaceFirst("\\{", "{\"name\":\"Someone else\",");
        assertThat(verifier(trusted(ec)).verify(rawOlder).reason())
                .isEqualTo(AgentCardSignatureVerifier.OLDER_NAMES_REPEATED);
    }

    @Test
    void oneGoodSignatureAmongOthersVerifiesAndEverySignerIsKept() throws Exception {
        ObjectNode card = card("1.0");
        ObjectNode bad = signed(card.deepCopy(), rsa, null);
        bad.put("description", "Changed.");
        ObjectNode good = signed(signed(card.deepCopy(), ec, null), rsa, null);
        ArrayNode both = JSON.createArrayNode();
        both.add(bad.get("signatures").get(0));
        good.get("signatures").forEach(both::add);
        good.set("signatures", both);
        CardSignature s = verifier(trusted(rsa, ec)).verify(good.toString());
        assertThat(s.status()).isEqualTo(CardSignature.Status.VERIFIED);
        assertThat(s.signedBy()).containsExactlyInAnyOrder(rsa.toPublicJWK().computeThumbprint().toString(),
                ec.toPublicJWK().computeThumbprint().toString());
    }

    @Test
    void onlyTheFirstEightSignaturesAreChecked() throws Exception {
        ObjectNode card = card("1.0");
        ArrayNode many = JSON.createArrayNode();
        for (int i = 0; i < AgentCardSignatureVerifier.MOST_SIGNATURES; i++) {
            ObjectNode one = signed(card.deepCopy(), new ECKeyGenerator(Curve.P_256).keyID("other-" + i).generate(),
                    null);
            many.add(one.get("signatures").get(0));
        }
        ObjectNode good = signed(card.deepCopy(), ec, null);
        many.add(good.get("signatures").get(0));
        card.set("signatures", many);
        assertThat(verifier(trusted(ec)).verify(card.toString()).status())
                .isEqualTo(CardSignature.Status.UNVERIFIABLE);
    }

    // ---------------------------------------------------------------------------------------------------------------
    // Signatures that can't be checked
    // ---------------------------------------------------------------------------------------------------------------

    @Test
    void aKeyTheGatewayDoesntKnowCantBeVerifiedNeverBad() throws Exception {
        ObjectNode card = signed(card("1.0"), ec, null);
        card.put("description", "Changed.");
        CardSignature unknown = verifier(trusted(rsa)).verify(card.toString());
        assertThat(unknown.status()).isEqualTo(CardSignature.Status.UNVERIFIABLE);
        assertThat(unknown.reason()).contains("doesn't know").contains("ec-1");

        CardSignature none = verifier(new AgentCardSigningKeys(null, null, noFetch(), clock())).verify(card.toString());
        assertThat(none.status()).isEqualTo(CardSignature.Status.UNVERIFIABLE);
        assertThat(none.reason()).isEqualTo(AgentCardSigningKeys.NO_KEYS_SET);
    }

    @Test
    void aKeyCarriedInTheSignatureIsNeverTrusted() throws Exception {
        ECKey attacker = new ECKeyGenerator(Curve.P_256).keyID("ec-1").generate();
        JWSHeader header = new JWSHeader.Builder(JWSAlgorithm.ES256).keyID("attacker-key").jwk(attacker.toPublicJWK())
                .build();
        ObjectNode card = signedWith(card("1.0"), header, new ECDSASigner(attacker));
        CardSignature s = verifier(trusted(ec)).verify(card.toString());
        assertThat(s.status()).isEqualTo(CardSignature.Status.UNVERIFIABLE);

        // The same kid as a trusted key, signed by another key: the trusted key decides, and it doesn't match.
        JWSHeader sameKid = new JWSHeader.Builder(JWSAlgorithm.ES256).keyID("ec-1").jwk(attacker.toPublicJWK()).build();
        ObjectNode forged = signedWith(card("1.0"), sameKid, new ECDSASigner(attacker));
        assertThat(verifier(trusted(ec)).verify(forged.toString()).status()).isEqualTo(CardSignature.Status.BAD);
    }

    @Test
    void algorithmsOutsideTheAllowedSetCantBeVerified() throws Exception {
        ObjectNode hmac = card("1.0");
        String header = Base64URL.encode("{\"alg\":\"HS256\",\"kid\":\"rsa-1\"}").toString();
        hmac.putArray("signatures").addObject().put("protected", header).put("signature", "c2lnbmF0dXJl");
        CardSignature s = verifier(trusted(rsa)).verify(hmac.toString());
        assertThat(s.status()).isEqualTo(CardSignature.Status.UNVERIFIABLE);
        assertThat(s.reason()).contains("algorithm").contains("HS256");

        ObjectNode none = card("1.0");
        String noneHeader = Base64URL.encode("{\"alg\":\"none\",\"kid\":\"rsa-1\"}").toString();
        none.putArray("signatures").addObject().put("protected", noneHeader).put("signature", "AA");
        assertThat(verifier(trusted(rsa)).verify(none.toString()).status())
                .isEqualTo(CardSignature.Status.UNVERIFIABLE);
    }

    @Test
    void aSignatureWithNoKeyIdOrWithExtensionsCantBeVerified() throws Exception {
        ObjectNode noKid = signedWith(card("1.0"), new JWSHeader.Builder(JWSAlgorithm.ES256).build(),
                new ECDSASigner(ec));
        assertThat(verifier(trusted(ec)).verify(noKid.toString()).reason())
                .isEqualTo(AgentCardSignatureVerifier.NO_KEY_ID);

        ObjectNode crit = signedWith(card("1.0"), new JWSHeader.Builder(JWSAlgorithm.ES256).keyID("ec-1")
                .customParam("exp", 1).criticalParams(java.util.Set.of("exp")).build(), new ECDSASigner(ec));
        assertThat(verifier(trusted(ec)).verify(crit.toString()).reason())
                .isEqualTo(AgentCardSignatureVerifier.EXTENSIONS);

        ObjectNode b64 = signedWith(card("1.0"), JWSHeader.parse(Base64URL.encode(
                "{\"alg\":\"ES256\",\"kid\":\"ec-1\",\"b64\":true}")), new ECDSASigner(ec));
        assertThat(verifier(trusted(ec)).verify(b64.toString()).reason())
                .isEqualTo(AgentCardSignatureVerifier.EXTENSIONS);
    }

    @Test
    void signaturesThatCantBeReadCantBeVerified() {
        ObjectNode notArray = card("1.0");
        notArray.put("signatures", "abc");
        assertThat(verifier(trusted(ec)).verify(notArray.toString()).reason())
                .isEqualTo(AgentCardSignatureVerifier.UNREADABLE);
        ObjectNode notBase64 = card("1.0");
        notBase64.putArray("signatures").addObject().put("protected", "not base64!").put("signature", "AA");
        assertThat(verifier(trusted(ec)).verify(notBase64.toString()).status())
                .isEqualTo(CardSignature.Status.UNVERIFIABLE);
        assertThat(verifier(trusted(ec)).verify("not json").reason()).isEqualTo(AgentCardSignatureVerifier.UNREADABLE);
    }

    // ---------------------------------------------------------------------------------------------------------------
    // Key rules
    // ---------------------------------------------------------------------------------------------------------------

    @Test
    void aKeyNotMeantForSigningOrForAnotherAlgorithmDoesntCheck() throws Exception {
        ObjectNode card = signed(card("1.0"), ec, null);
        ECKey encryption = new ECKey.Builder(ec.toPublicJWK()).keyUse(KeyUse.ENCRYPTION).build();
        assertThat(verifier(trusted(encryption)).verify(card.toString()).reason())
                .isEqualTo(AgentCardSignatureVerifier.NOT_FOR_SIGNING);
        ECKey otherAlg = new ECKey.Builder(ec.toPublicJWK()).algorithm(JWSAlgorithm.ES384).build();
        assertThat(verifier(trusted(otherAlg)).verify(card.toString()).reason())
                .isEqualTo(AgentCardSignatureVerifier.KEY_DOESNT_FIT);
        ECKey otherCurve = new ECKeyGenerator(Curve.P_384).keyID("ec-1").generate();
        assertThat(verifier(trusted(otherCurve)).verify(card.toString()).reason())
                .isEqualTo(AgentCardSignatureVerifier.KEY_DOESNT_FIT);
    }

    @Test
    void anExpiredOrNotYetValidKeyDoesntCheck() throws Exception {
        ObjectNode card = signed(card("1.0"), ec, null);
        ECKey expired = new ECKey.Builder(ec.toPublicJWK()).expirationTime(Date.from(NOW.minusSeconds(1))).build();
        assertThat(verifier(trusted(expired)).verify(card.toString()).reason())
                .isEqualTo(AgentCardSignatureVerifier.KEY_EXPIRED);
        ECKey later = new ECKey.Builder(ec.toPublicJWK()).notBeforeTime(Date.from(NOW.plusSeconds(60))).build();
        assertThat(verifier(trusted(later)).verify(card.toString()).reason())
                .isEqualTo(AgentCardSignatureVerifier.KEY_NOT_YET);
        ECKey current = new ECKey.Builder(ec.toPublicJWK()).notBeforeTime(Date.from(NOW.minusSeconds(60)))
                .expirationTime(Date.from(NOW.plusSeconds(60))).build();
        assertThat(verifier(trusted(current)).verify(card.toString()).status())
                .isEqualTo(CardSignature.Status.VERIFIED);
    }

    @Test
    void anRsaKeyUnder2048BitsIsTooWeak() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");
        g.initialize(1024);
        KeyPair weak = g.generateKeyPair();
        RSAKey weakKey = new RSAKey.Builder((RSAPublicKey) weak.getPublic()).privateKey((RSAPrivateKey) weak.getPrivate())
                .keyID("weak").build();
        JWSHeader header = new JWSHeader.Builder(JWSAlgorithm.RS256).keyID("weak").build();
        RSASSASigner signer = new RSASSASigner((RSAPrivateKey) weak.getPrivate(), true);
        ObjectNode card = signedWith(card("1.0"), header, signer);
        assertThat(verifier(trusted(weakKey)).verify(card.toString()).reason())
                .isEqualTo(AgentCardSignatureVerifier.KEY_TOO_WEAK);
    }

    @Test
    void theTrustedFileIsReadAgainWhenItChanges() throws Exception {
        Path file = dir.resolve("trusted.json");
        Files.writeString(file, new JWKSet(rsa.toPublicJWK()).toString());
        AgentCardSigningKeys keys = new AgentCardSigningKeys(file.toString(), null, noFetch(), clock());
        ObjectNode card = signed(card("1.0"), ec, null);
        assertThat(verifier(keys).verify(card.toString()).status()).isEqualTo(CardSignature.Status.UNVERIFIABLE);

        Files.writeString(file, new JWKSet(List.of(rsa.toPublicJWK(), ec.toPublicJWK())).toString());
        Files.setLastModifiedTime(file, FileTime.from(Instant.now().plusSeconds(5)));
        assertThat(verifier(keys).verify(card.toString()).status()).isEqualTo(CardSignature.Status.VERIFIED);

        Files.writeString(file, "{not a key set");
        Files.setLastModifiedTime(file, FileTime.from(Instant.now().plusSeconds(10)));
        CardSignature broken = verifier(keys).verify(card.toString());
        assertThat(broken.status()).isEqualTo(CardSignature.Status.UNVERIFIABLE);
        assertThat(broken.reason()).isEqualTo(AgentCardSigningKeys.TRUSTED_KEYS_UNREADABLE);
    }

    @Test
    void privateKeyMaterialInTheTrustedFileIsNeverUsedAsSuch() throws Exception {
        Path file = dir.resolve("with-private.json");
        Files.writeString(file, new JWKSet(ec).toString(false));
        AgentCardSigningKeys keys = new AgentCardSigningKeys(file.toString(), null, noFetch(), clock());
        AgentCardSigningKeys.Found found = keys.find("ec-1", null);
        assertThat(found.keys()).hasSize(1);
        assertThat(found.keys().get(0).isPrivate()).isFalse();
    }

    // ---------------------------------------------------------------------------------------------------------------
    // Key addresses (jku)
    // ---------------------------------------------------------------------------------------------------------------

    @Test
    void aKeyAddressUnderAnAllowedOneIsReadOnceAndKept() throws Exception {
        AtomicInteger reads = new AtomicInteger();
        MutableClock clock = new MutableClock(NOW);
        AgentCardSigningKeys keys = new AgentCardSigningKeys(null, "https://keys.example.org/agents/",
                uri -> {
                    reads.incrementAndGet();
                    return new JWKSet(ec.toPublicJWK()).toString().getBytes(StandardCharsets.UTF_8);
                }, clock);
        ObjectNode card = signed(card("1.0"), ec, URI.create("https://keys.example.org/agents/jwks.json"));
        AgentCardSignatureVerifier v = new AgentCardSignatureVerifier(keys, clock);
        assertThat(v.verify(card.toString()).status()).isEqualTo(CardSignature.Status.VERIFIED);
        assertThat(v.verify(card.toString()).status()).isEqualTo(CardSignature.Status.VERIFIED);
        assertThat(reads).hasValue(1);
        clock.now = NOW.plus(Duration.ofMinutes(11));
        v.verify(card.toString());
        assertThat(reads).hasValue(2);
    }

    @Test
    void aKeyAddressThatIsntAllowedOrCantBeReadCantVerify() throws Exception {
        AgentCardSigningKeys keys = new AgentCardSigningKeys(null, "https://keys.example.org/agents/",
                uri -> {
                    throw new IOException("down");
                }, clock());
        ObjectNode elsewhere = signed(card("1.0"), ec, URI.create("https://evil.example.org/agents/jwks.json"));
        assertThat(verifier(keys).verify(elsewhere.toString()).reason())
                .isEqualTo(AgentCardSigningKeys.KEY_URL_NOT_TRUSTED);
        ObjectNode down = signed(card("1.0"), ec, URI.create("https://keys.example.org/agents/jwks.json"));
        assertThat(verifier(keys).verify(down.toString()).reason()).isEqualTo(AgentCardSigningKeys.KEY_URL_UNREADABLE);
    }

    @Test
    void keyAddressRules() {
        List<URI> allowed = AgentCardSigningKeys.prefixes(
                "https://keys.example.org/agents/, https://one.example.org/jwks.json?v=1");
        assertThat(AgentCardSigningKeys.allowed(URI.create("https://keys.example.org/agents/a.json"), allowed)).isTrue();
        assertThat(AgentCardSigningKeys.allowed(URI.create("https://KEYS.example.org:443/agents/x/y"), allowed))
                .isTrue();
        assertThat(AgentCardSigningKeys.allowed(URI.create("https://one.example.org/jwks.json?v=1"), allowed))
                .isTrue();
        for (String no : List.of("http://keys.example.org/agents/a.json",
                "https://keys.example.org:8443/agents/a.json",
                "https://keys.example.org/agentsx/a.json",
                "https://keys.example.org/agents/../admin/a.json",
                "https://keys.example.org/agents/%2e%2e/admin.json",
                "https://user@keys.example.org/agents/a.json",
                "https://keys.example.org/agents/a.json#frag",
                "https://keys.example.org/agents/a.json?x=1",
                "https://one.example.org/jwks.json",
                "https://one.example.org/jwks.json?v=2",
                "https://other.example.org/agents/a.json")) {
            assertThat(AgentCardSigningKeys.allowed(URI.create(no), allowed)).as(no).isFalse();
        }
        assertThat(AgentCardSigningKeys.allowed(URI.create("https://keys.example.org/agents/a.json"), List.of()))
                .isFalse();
        assertThat(AgentCardSigningKeys.prefixes("")).isEmpty();
        assertThatThrownBy(() -> AgentCardSigningKeys.prefixes("http://keys.example.org/"))
                .isInstanceOf(IllegalStateException.class);
        assertThatThrownBy(() -> AgentCardSigningKeys.prefixes("not a url"))
                .isInstanceOf(IllegalStateException.class);
        assertThatThrownBy(() -> AgentCardSigningKeys.prefixes("https://keys.example.org/a/../"))
                .isInstanceOf(IllegalStateException.class);
    }

    @Test
    void theVersionIsTheHighestDeclared() throws Exception {
        assertThat(AgentCardSignatureVerifier.majorVersion(JSON.readTree("{}"))).isZero();
        assertThat(AgentCardSignatureVerifier.majorVersion(JSON.readTree("{\"protocolVersion\":\"0.3.0\"}"))).isZero();
        assertThat(AgentCardSignatureVerifier.majorVersion(JSON.readTree("{\"protocolVersion\":\"1.0\"}"))).isOne();
        assertThat(AgentCardSignatureVerifier.majorVersion(JSON.readTree(
                "{\"protocolVersion\":\"0.3.0\",\"supportedInterfaces\":[{\"protocolVersion\":\"1.2\"}]}"))).isOne();
        assertThat(AgentCardSignatureVerifier.majorVersion(JSON.readTree("{\"protocolVersion\":\"v1\"}"))).isZero();
    }

    // ---------------------------------------------------------------------------------------------------------------
    // Helpers
    // ---------------------------------------------------------------------------------------------------------------

    private static ObjectNode card(String protocolVersion) {
        ObjectNode c = JSON.createObjectNode();
        c.put("name", "News Sentiment Agent");
        c.put("description", "Reports recent news sentiment.");
        c.put("version", "1.0.0");
        if (protocolVersion.startsWith("1")) {
            c.putArray("supportedInterfaces").addObject().put("url", "https://agent.example.org/a2a")
                    .put("protocolBinding", "JSONRPC").put("protocolVersion", protocolVersion);
        } else {
            c.put("url", "https://agent.example.org/");
            c.put("protocolVersion", protocolVersion);
        }
        c.putObject("capabilities").put("streaming", true);
        c.putArray("defaultInputModes").add("text/plain");
        c.putArray("defaultOutputModes").add("text/plain");
        ObjectNode skill = c.putArray("skills").addObject();
        skill.put("id", "news_sentiment");
        skill.put("name", "News sentiment");
        skill.put("description", "Recent news sentiment for a ticker.");
        skill.putArray("tags").add("news");
        return c;
    }

    /** Signs the card's standard form (without its signatures) with the key, adding the signature. */
    private static ObjectNode signed(ObjectNode card, JWK key, URI jku) throws Exception {
        JWSAlgorithm alg = key instanceof RSAKey ? JWSAlgorithm.RS256 : JWSAlgorithm.ES256;
        JWSHeader.Builder header = new JWSHeader.Builder(alg).keyID(key.getKeyID());
        if (jku != null) {
            header.jwkURL(jku);
        }
        JWSSigner signer = key instanceof RSAKey r ? new RSASSASigner(r) : new ECDSASigner((ECKey) key);
        return signedWith(card, header.build(), signer);
    }

    private static ObjectNode signedWith(ObjectNode card, JWSHeader header, JWSSigner signer) throws Exception {
        ObjectNode payload = card.deepCopy();
        payload.remove("signatures");
        return addSignature(card, header, signer, payload);
    }

    /** The card as served, with a signature over another form of it (what a signer that dropped members signed). */
    private static ObjectNode withSignatureOver(ObjectNode served, ObjectNode signedForm, ECKey key) throws Exception {
        return addSignature(served.deepCopy(), new JWSHeader.Builder(JWSAlgorithm.ES256).keyID(key.getKeyID()).build(),
                new ECDSASigner(key), signedForm);
    }

    private static ObjectNode addSignature(ObjectNode card, JWSHeader header, JWSSigner signer, ObjectNode payload)
            throws Exception {
        String protectedPart = header.toBase64URL().toString();
        byte[] input = (protectedPart + "." + Base64URL.encode(Rfc8785.bytes(payload)))
                .getBytes(StandardCharsets.US_ASCII);
        Base64URL signature = signer.sign(header, input);
        ArrayNode signatures = card.has("signatures") && card.get("signatures").isArray()
                ? (ArrayNode) card.get("signatures") : card.putArray("signatures");
        signatures.addObject().put("protected", protectedPart).put("signature", signature.toString());
        return card;
    }

    private static ObjectNode signedEd(ObjectNode card, String kid) throws Exception {
        String protectedPart = Base64URL.encode("{\"alg\":\"EdDSA\",\"kid\":\"" + kid + "\"}").toString();
        ObjectNode payload = card.deepCopy();
        payload.remove("signatures");
        byte[] input = (protectedPart + "." + Base64URL.encode(Rfc8785.bytes(payload)))
                .getBytes(StandardCharsets.US_ASCII);
        Signature s = Signature.getInstance("Ed25519");
        s.initSign(ed.getPrivate());
        s.update(input);
        card.putArray("signatures").addObject().put("protected", protectedPart)
                .put("signature", Base64URL.encode(s.sign()).toString());
        return card;
    }

    private AgentCardSigningKeys trusted(JWK... keys) {
        try {
            Path file = Files.createTempFile(dir, "trusted", ".json");
            List<JWK> list = new ArrayList<>();
            for (JWK k : keys) {
                list.add(k.toPublicJWK());
            }
            Files.writeString(file, new JWKSet(list).toString());
            return new AgentCardSigningKeys(file.toString(), null, noFetch(), clock());
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    private static AgentCardSignatureVerifier verifier(AgentCardSigningKeys keys) {
        return new AgentCardSignatureVerifier(keys, clock());
    }

    private static AgentCardSigningKeys.KeyUrlFetcher noFetch() {
        return uri -> {
            throw new IOException("no key addresses in this test");
        };
    }

    private static Clock clock() {
        return Clock.fixed(NOW, ZoneOffset.UTC);
    }

    private static String resource(String name) throws IOException {
        try (var in = AgentCardSignatureVerifierTest.class.getResourceAsStream("/capability/signing/" + name)) {
            if (in == null) {
                throw new IOException("missing " + name);
            }
            return new String(in.readAllBytes(), StandardCharsets.UTF_8);
        }
    }

    private static final class MutableClock extends Clock {
        volatile Instant now;

        MutableClock(Instant now) {
            this.now = now;
        }

        @Override
        public java.time.ZoneId getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(java.time.ZoneId zone) {
            return this;
        }

        @Override
        public Instant instant() {
            return now;
        }
    }
}
