package com.ws.wsAgenticSecurityGateway.security.admin;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.MACSigner;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.PlainJWT;
import com.nimbusds.jwt.SignedJWT;
import org.springframework.security.oauth2.core.OAuth2TokenValidatorResult;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Admin tokens for the tests, signed the way the identity provider signs them (RS256 with a key of its own). Public
 * for the tests that drive the admin routes from other packages.
 */
public final class TestTokens {

    public static final String ISSUER = "http://localhost:8180/realms/ws-gateway";
    public static final String TENANT = "amitdev.local";
    public static final String SUB = "sub-admin";
    public static final RSAKey KEY = generate("k1");
    static final RSAKey OTHER_KEY = generate("k2");

    private TestTokens() {
    }

    private static RSAKey generate(String kid) {
        try {
            return new RSAKeyGenerator(2048).keyID(kid).generate();
        } catch (JOSEException e) {
            throw new IllegalStateException(e);
        }
    }

    /** A gateway admin's token from the dashboard's sign-in, signed in a minute before {@code now}. */
    public static JWTClaimsSet.Builder admin(Instant now) {
        return new JWTClaimsSet.Builder()
                .issuer(ISSUER)
                .subject(SUB)
                .audience(List.of("ws-gateway-admin", "account"))
                .claim("azp", "ws-gateway-dashboard")
                .claim("typ", "Bearer")
                .issueTime(Date.from(now.minusSeconds(10)))
                .expirationTime(Date.from(now.plusSeconds(290)))
                .claim("auth_time", now.minusSeconds(60).getEpochSecond())
                .claim("realm_access", Map.of("roles", List.of("default-roles-ws-gateway", "gateway-admin")))
                .claim("preferred_username", "gw-admin")
                .jwtID(UUID.randomUUID().toString());
    }

    /** A person's token from the console's sign-in: not an admin token. */
    public static JWTClaimsSet.Builder console(Instant now) {
        return admin(now).audience(List.of("account")).claim("azp", "agent-console");
    }

    public static String sign(JWTClaimsSet.Builder claims) {
        return sign(claims.build(), KEY, JWSAlgorithm.RS256, JOSEObjectType.JWT);
    }

    static String sign(JWTClaimsSet claims, RSAKey key, JWSAlgorithm alg, JOSEObjectType typ) {
        try {
            JWSHeader.Builder header = new JWSHeader.Builder(alg).keyID(key.getKeyID());
            if (typ != null) {
                header.type(typ);
            }
            SignedJWT jwt = new SignedJWT(header.build(), claims);
            jwt.sign(new RSASSASigner(key));
            return jwt.serialize();
        } catch (JOSEException e) {
            throw new IllegalStateException(e);
        }
    }

    /** Signed with a shared secret (HS256) instead of the identity provider's key. */
    static String signHmac(JWTClaimsSet claims) {
        try {
            SignedJWT jwt = new SignedJWT(new JWSHeader(JWSAlgorithm.HS256), claims);
            jwt.sign(new MACSigner("a-shared-secret-of-at-least-32-bytes!!".getBytes(StandardCharsets.UTF_8)));
            return jwt.serialize();
        } catch (JOSEException e) {
            throw new IllegalStateException(e);
        }
    }

    /** Not signed at all (alg none). */
    static String unsigned(JWTClaimsSet claims) {
        return new PlainJWT(claims).serialize();
    }

    /** Checks only the signature, the way the gateway's per-issuer check does; the claims are checked afterwards. */
    public static JwtDecoder verifier(RSAKey key) {
        try {
            NimbusJwtDecoder decoder = NimbusJwtDecoder.withPublicKey(key.toRSAPublicKey())
                    .signatureAlgorithm(SignatureAlgorithm.RS256)
                    .jwtProcessorCustomizer(IssuerVerifiers::allowAccessTokenTypes).build();
            decoder.setJwtValidator(token -> OAuth2TokenValidatorResult.success());
            return decoder;
        } catch (JOSEException e) {
            throw new IllegalStateException(e);
        }
    }
}
