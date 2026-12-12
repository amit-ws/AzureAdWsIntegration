package com.ws.wsAgenticSecurityGateway.security.admin;

import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.proc.DefaultJOSEObjectTypeVerifier;
import com.nimbusds.jose.proc.JOSEObjectTypeVerifier;
import com.nimbusds.jose.proc.SecurityContext;
import com.nimbusds.jwt.proc.ConfigurableJWTProcessor;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.ws.wsAgenticSecurityGateway.authConfig.entity.GatewayAuthConfigEntity;
import com.ws.wsAgenticSecurityGateway.authConfig.repository.GatewayAuthConfigRepository;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.client.SimpleClientHttpRequestFactory;
import org.springframework.security.oauth2.core.OAuth2TokenValidatorResult;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.stereotype.Component;
import org.springframework.web.client.RestOperations;
import org.springframework.web.client.RestTemplate;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * The signature check for admin tokens, per identity provider: each issuer's tokens are checked against the keys that
 * issuer publishes, found from that tenant's sign-in settings (their key address, else the provider's discovery
 * document). Only the signature is checked here; {@link AdminJwtDecoder} checks every claim itself.
 *
 * <p>Keys are fetched with ordinary certificate checking (an identity provider with its own certificate needs it in
 * the gateway's trust store). A verifier is kept for {@value #KEEP_MINUTES} minutes; the keys inside it are cached and
 * fetched again when a token names a key it doesn't know (the provider rotated its keys).
 */
@Slf4j
@Component
public class IssuerVerifiers {

    static final long KEEP_MINUTES = 5;
    private static final Duration KEEP = Duration.ofMinutes(KEEP_MINUTES);
    private static final Duration TIMEOUT = Duration.ofSeconds(5);
    private static final String SIGN_IN_MODE = "oauth2";

    private record Kept(String keysAddress, JwtDecoder verifier, Instant until) {
    }

    private final GatewayAuthConfigRepository repository;
    private final RestOperations http;
    private final ObjectMapper json;
    private final Clock clock;
    private final Map<String, Kept> byIssuer = new ConcurrentHashMap<>();

    @Autowired
    /**
     * The header types an access token may carry: "JWT" (most identity providers, Keycloak included), the access-token
     * type from RFC 9068 ("at+jwt", some providers), or none. Whether it is an access token at all is checked after.
     */
    static final JOSEObjectTypeVerifier<SecurityContext> ACCESS_TOKEN_TYPES = new DefaultJOSEObjectTypeVerifier<>(
            JOSEObjectType.JWT, new JOSEObjectType("at+jwt"), new JOSEObjectType("application/at+jwt"), null);

    static void allowAccessTokenTypes(ConfigurableJWTProcessor<SecurityContext> processor) {
        processor.setJWSTypeVerifier(ACCESS_TOKEN_TYPES);
    }

    @Autowired
    public IssuerVerifiers(GatewayAuthConfigRepository repository, ObjectMapper json) {
        this(repository, timedRestTemplate(), json, Clock.systemUTC());
    }

    IssuerVerifiers(GatewayAuthConfigRepository repository, RestOperations http, ObjectMapper json, Clock clock) {
        this.repository = repository;
        this.http = http;
        this.json = json;
        this.clock = clock;
    }

    /**
     * A decoder that checks a token's signature against the keys {@code issuer} publishes, and nothing else.
     *
     * @throws AdminTokenRefusedException {@link AdminRefusal#KEYS_UNAVAILABLE} when the issuer's keys can't be found
     */
    public JwtDecoder verifierFor(String issuer) {
        Instant now = clock.instant();
        Kept kept = byIssuer.get(issuer);
        if (kept != null && now.isBefore(kept.until())) {
            return kept.verifier();
        }
        String keysAddress = keysAddressFor(issuer);
        if (keysAddress == null) {
            throw new AdminTokenRefusedException(AdminRefusal.KEYS_UNAVAILABLE);
        }
        JwtDecoder verifier = kept != null && keysAddress.equals(kept.keysAddress())
                ? kept.verifier()
                : signatureOnly(keysAddress);
        byIssuer.put(issuer, new Kept(keysAddress, verifier, now.plus(KEEP)));
        return verifier;
    }

    /** Forget every kept verifier (the sign-in settings changed). */
    public void forget() {
        byIssuer.clear();
    }

    private JwtDecoder signatureOnly(String keysAddress) {
        NimbusJwtDecoder decoder = NimbusJwtDecoder.withJwkSetUri(keysAddress)
                .jwsAlgorithm(SignatureAlgorithm.RS256)
                .restOperations(http)
                .jwtProcessorCustomizer(IssuerVerifiers::allowAccessTokenTypes)
                .build();
        decoder.setJwtValidator(token -> OAuth2TokenValidatorResult.success()); // the claims are checked by the caller
        return decoder;
    }

    /** The issuer's key address: from its sign-in settings, else from its discovery document; null when not found. */
    private String keysAddressFor(String issuer) {
        if (issuer == null || issuer.isBlank()) {
            return null;
        }
        List<GatewayAuthConfigEntity> rows = repository.findByEnabledTrueAndAuthMode(SIGN_IN_MODE);
        for (GatewayAuthConfigEntity row : rows == null ? List.<GatewayAuthConfigEntity>of() : rows) {
            if (row != null && issuer.equals(row.getIssuerUri()) && row.getJwksUri() != null
                    && !row.getJwksUri().isBlank()) {
                return row.getJwksUri().trim();
            }
        }
        return discover(issuer);
    }

    private String discover(String issuer) {
        String address = issuer.endsWith("/") ? issuer.substring(0, issuer.length() - 1) : issuer;
        try {
            String body = http.getForObject(address + "/.well-known/openid-configuration", String.class);
            JsonNode doc = body == null ? null : json.readTree(body);
            if (doc == null || !issuer.equals(doc.path("issuer").asText(null))) {
                log.warn("The discovery document of {} doesn't name that issuer; admin sign-ins from it are refused",
                        issuer);
                return null;
            }
            String keys = doc.path("jwks_uri").asText(null);
            return keys == null || keys.isBlank() ? null : keys;
        } catch (Exception e) {
            log.warn("The discovery document of {} couldn't be read ({}); admin sign-ins from it are refused for now",
                    issuer, e.getClass().getSimpleName());
            return null;
        }
    }

    private static RestTemplate timedRestTemplate() {
        SimpleClientHttpRequestFactory factory = new SimpleClientHttpRequestFactory();
        factory.setConnectTimeout((int) TIMEOUT.toMillis());
        factory.setReadTimeout((int) TIMEOUT.toMillis());
        return new RestTemplate(factory);
    }
}
