package com.ws.wsAgenticSecurityGateway.audit.evidence;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.JWSObject;
import com.nimbusds.jose.Payload;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jose.crypto.ECDSAVerifier;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import com.ws.wsAgenticSecurityGateway.common.crypto.SecretCryptoService;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.support.TransactionOperations;
import org.springframework.transaction.support.TransactionTemplate;

import com.ws.wsAgenticSecurityGateway.intent.service.CanonicalJson;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.temporal.ChronoUnit;
import java.util.Base64;
import java.text.ParseException;
import java.time.Clock;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Each tenant's report-signing keys (engine plan, build order step 57; NIST AU-10, SP 800-57 one key per purpose): ES256
 * keys that sign the run report files the gateway saves, as a detached JSON Web Signature (RFC 7515, appendix F) over
 * the file's canonical bytes. The tenant's first key is made the first time a report is saved; an admin can rotate it
 * with a reason. A retired key's private part is erased and its public part kept for good, so a file it signed years
 * ago still checks. The public keys are published, so anyone holding a file can check it without the gateway.
 */
@Slf4j
@Service
public class EvidenceKeyService {

    public static final String ALG = "ES256";
    /** What the keys' seals are made for, from each tenant's data keys. */
    public static final String SEAL_PURPOSE = "evidence-key";
    static final String SEAL_FORM = "evidence-key-v1";
    static final String FIRST_KEY_REASON = "The tenant's first report-signing key";
    private static final SecureRandom RANDOM = new SecureRandom();
    private static final String ID_CHARS = "abcdefghijklmnopqrstuvwxyz0123456789";
    private static final DateTimeFormatter DAY = DateTimeFormatter.ofPattern("yyyyMMdd", Locale.ROOT);
    private static final DateTimeFormatter MICROS = DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH:mm:ss.SSSSSS",
            Locale.ROOT);

    /** A signature over a file: the algorithm, the key that made it, and the detached JSON Web Signature. */
    public record Signature(String alg, String kid, String value) {
    }

    /** A signature, and whether the tenant's first key was made for it. */
    public record Signed(Signature signature, boolean madeKey) {
    }

    /** What checking a signature found. */
    public enum Verdict {
        /** The file is as the gateway signed it. */
        VALID,
        /** The file was changed after it was signed (or the signature was). */
        CHANGED,
        /** The signature names a key this tenant doesn't have. */
        UNKNOWN_KEY,
        /** The signature names a key in the tenant's table that the gateway didn't make (its seal doesn't match). */
        UNTRUSTED_KEY,
        /** There is no signature, or it isn't one the gateway makes. */
        MALFORMED
    }

    /** A rotation: the new key, and the key it retired (null when the tenant had none). */
    public record Rotation(String newKeyId, String retiredKeyId) {
    }

    /** One key, as an admin sees it: never the key itself. */
    public record KeyView(String id, String status, String alg, LocalDateTime createdAt, String createdBy,
                         String reason, LocalDateTime retiredAt, String retiredBy, boolean trusted) {
    }

    /** Someone else rotated (or made) the tenant's key at the same moment. */
    public static class RotationRacedException extends RuntimeException {
        public RotationRacedException() {
            super("The report-signing key was rotated by someone else first");
        }
    }

    private final EvidenceKeyRepository repository;
    private final SecretCryptoService crypto;
    private final TransactionOperations own;
    private final Clock clock;
    /** Each tenant's active key, read once: only one per tenant, so a retired key's private part is dropped. */
    private final Map<String, Loaded> signingKeys = new ConcurrentHashMap<>();

    private record Loaded(String id, ECKey key) {
    }

    @Autowired
    public EvidenceKeyService(EvidenceKeyRepository repository, SecretCryptoService crypto,
                              PlatformTransactionManager transactionManager) {
        this(repository, crypto, ownTransactions(transactionManager), Clock.systemUTC());
    }

    EvidenceKeyService(EvidenceKeyRepository repository, SecretCryptoService crypto, TransactionOperations own,
                       Clock clock) {
        this.repository = repository;
        this.crypto = crypto;
        this.own = own;
        this.clock = clock;
    }

    private static TransactionOperations ownTransactions(PlatformTransactionManager transactionManager) {
        TransactionTemplate t = new TransactionTemplate(transactionManager);
        t.setPropagationBehavior(TransactionDefinition.PROPAGATION_REQUIRES_NEW);
        return t;
    }

    // ── Signing ─────────────────────────────────────────────────────────────────────────────────────────────

    /** Signs bytes with the tenant's active key, making the tenant's first key when it has none ({@code by} made it). */
    public Signed sign(String tenant, byte[] bytes, String by) {
        boolean made = false;
        Optional<EvidenceKeyEntity> active = repository.findFirstByWsTenantNameAndStatus(tenant,
                EvidenceKeyEntity.ACTIVE);
        if (active.isEmpty()) {
            made = makeFirst(tenant, by);
            active = repository.findFirstByWsTenantNameAndStatus(tenant, EvidenceKeyEntity.ACTIVE);
        }
        EvidenceKeyEntity key = active.orElseThrow(() -> new IllegalStateException(
                "The tenant has no report-signing key after one was made"));
        if (!trusted(key)) {
            log.error("Report-signing key {} of tenant {} wasn't made by the gateway (its seal doesn't match): nothing "
                    + "is signed with it. Rotate the key.", key.getId(), tenant);
            throw new IllegalStateException("The tenant's report-signing key isn't one the gateway made");
        }
        try {
            JWSObject jws = new JWSObject(new JWSHeader.Builder(JWSAlgorithm.ES256).keyID(key.getId()).build(),
                    new Payload(bytes));
            jws.sign(new ECDSASigner(privateKey(key)));
            return new Signed(new Signature(ALG, key.getId(), jws.serialize(true)), made);
        } catch (JOSEException e) {
            throw new IllegalStateException("The report couldn't be signed", e);
        }
    }

    /** Checks a signature over bytes against the tenant's keys, active or retired. */
    public Verdict verify(String tenant, byte[] bytes, Signature signature) {
        if (signature == null || !ALG.equals(signature.alg()) || blank(signature.kid()) || blank(signature.value())) {
            return Verdict.MALFORMED;
        }
        Optional<EvidenceKeyEntity> key = repository.findByIdAndWsTenantName(signature.kid(), tenant);
        if (key.isEmpty()) {
            return Verdict.UNKNOWN_KEY;
        }
        if (!trusted(key.get())) {
            log.error("Report-signing key {} of tenant {} wasn't made by the gateway (its seal doesn't match): a file "
                    + "naming it isn't vouched for", signature.kid(), tenant);
            return Verdict.UNTRUSTED_KEY;
        }
        JWSObject parsed;
        try {
            parsed = JWSObject.parse(signature.value(), new Payload(bytes));
        } catch (ParseException | IllegalArgumentException e) {
            return Verdict.MALFORMED;
        }
        if (!JWSAlgorithm.ES256.equals(parsed.getHeader().getAlgorithm())
                || !signature.kid().equals(parsed.getHeader().getKeyID())
                || parsed.getHeader().getCriticalParams() != null) {
            return Verdict.MALFORMED;
        }
        try {
            ECKey publicKey = JWK.parse(key.get().getPublicJwk()).toECKey();
            return parsed.verify(new ECDSAVerifier(publicKey)) ? Verdict.VALID : Verdict.CHANGED;
        } catch (ParseException | JOSEException | IllegalStateException e) {
            log.warn("Report-signing key {} of tenant {} can't check a signature ({})", signature.kid(), tenant,
                    e.getClass().getSimpleName());
            return Verdict.CHANGED;
        }
    }

    // ── Keys ────────────────────────────────────────────────────────────────────────────────────────────────

    /** The tenant's public keys, active and retired, for anyone checking a file. */
    public JWKSet jwks(String tenant) {
        List<JWK> keys = repository.findByWsTenantNameOrderByCreatedAtDesc(tenant).stream()
                .filter(k -> {
                    if (trusted(k)) {
                        return true;
                    }
                    log.error("Report-signing key {} of tenant {} wasn't made by the gateway (its seal doesn't "
                            + "match): it isn't published", k.getId(), tenant);
                    return false;
                })
                .map(k -> {
                    try {
                        return JWK.parse(k.getPublicJwk());
                    } catch (ParseException e) {
                        log.warn("Report-signing key {} has a public key that can't be read", k.getId());
                        return null;
                    }
                })
                .filter(Objects::nonNull)
                .toList();
        return new JWKSet(keys);
    }

    /** The tenant's keys, newest first, as an admin sees them. */
    public List<KeyView> keysOf(String tenant) {
        List<KeyView> out = new ArrayList<>();
        for (EvidenceKeyEntity k : repository.findByWsTenantNameOrderByCreatedAtDesc(tenant)) {
            out.add(new KeyView(k.getId(), k.getStatus(), k.getAlg(), k.getCreatedAt(), k.getCreatedBy(),
                    k.getReason(), k.getRetiredAt(), k.getRetiredBy(), trusted(k)));
        }
        return out;
    }

    /**
     * Makes a new active key for the tenant and retires the one it had, erasing its private part, in one transaction.
     * Throws {@link RotationRacedException} when someone else rotated it first.
     */
    public Rotation rotate(String tenant, String by, String reason) {
        EvidenceKeyEntity fresh = fresh(tenant, by, reason);
        try {
            Rotation r = own.execute(status -> {
                Optional<EvidenceKeyEntity> current = repository.findFirstByWsTenantNameAndStatus(tenant,
                        EvidenceKeyEntity.ACTIVE);
                String retired = null;
                if (current.isPresent()) {
                    if (repository.retire(current.get().getId(), tenant, now(), by) != 1) {
                        throw new RotationRacedException();
                    }
                    retired = current.get().getId();
                }
                repository.saveAndFlush(fresh);
                return new Rotation(fresh.getId(), retired);
            });
            signingKeys.remove(tenant);
            log.info("Report-signing key {} made for tenant {}{}", fresh.getId(), tenant,
                    r != null && r.retiredKeyId() != null ? "; " + r.retiredKeyId() + " retired" : "");
            return r;
        } catch (DataIntegrityViolationException e) {
            throw new RotationRacedException();
        }
    }

    /** Makes the tenant's first key. False when another call made it first (that key is then used). */
    private boolean makeFirst(String tenant, String by) {
        EvidenceKeyEntity fresh = fresh(tenant, by, FIRST_KEY_REASON);
        try {
            own.executeWithoutResult(status -> repository.saveAndFlush(fresh));
            log.info("Report-signing key {} made for tenant {}", fresh.getId(), tenant);
            return true;
        } catch (DataIntegrityViolationException taken) {
            return false;
        }
    }

    private EvidenceKeyEntity fresh(String tenant, String by, String reason) {
        LocalDateTime at = now();
        String id = "ek-" + DAY.format(at) + "-" + randomId();
        try {
            ECKey key = new ECKeyGenerator(Curve.P_256).keyID(id).keyUse(KeyUse.SIGNATURE)
                    .algorithm(JWSAlgorithm.ES256).generate();
            String publicJwk = key.toPublicJWK().toJSONString();
            String sealKeyId = crypto.activeKeyId(tenant);
            return EvidenceKeyEntity.builder()
                    .id(id)
                    .wsTenantName(tenant)
                    .alg(ALG)
                    .status(EvidenceKeyEntity.ACTIVE)
                    .activeSlot(1)
                    .publicJwk(publicJwk)
                    .privateSealed(crypto.encryptWith(sealKeyId, tenant, key.toJSONString()))
                    .createdAt(at)
                    .createdBy(by)
                    .reason(reason)
                    .keySeal(seal(crypto.purposeKey(sealKeyId, SEAL_PURPOSE), id, tenant, ALG, publicJwk, at))
                    .keySealKeyId(sealKeyId)
                    .build();
        } catch (JOSEException e) {
            throw new IllegalStateException("A report-signing key couldn't be made", e);
        }
    }

    /**
     * The private part of the tenant's active key. Kept in memory for the tenant's active key only: when another
     * gateway rotated the key, the next signature reads the new one and the retired one's private part is dropped.
     */
    private ECKey privateKey(EvidenceKeyEntity key) {
        Loaded cached = signingKeys.get(key.getWsTenantName());
        if (cached != null && cached.id().equals(key.getId())) {
            return cached.key();
        }
        if (blank(key.getPrivateSealed())) {
            throw new IllegalStateException("Report-signing key " + key.getId() + " has no private part");
        }
        ECKey loaded;
        try {
            loaded = ECKey.parse(crypto.decryptIfEncrypted(key.getWsTenantName(), key.getPrivateSealed()));
        } catch (ParseException e) {
            throw new IllegalStateException("Report-signing key " + key.getId() + " can't be read", e);
        }
        signingKeys.put(key.getWsTenantName(), new Loaded(key.getId(), loaded));
        return loaded;
    }

    private LocalDateTime now() {
        return LocalDateTime.ofInstant(clock.instant(), ZoneOffset.UTC).truncatedTo(ChronoUnit.MICROS);
    }

    /** Whether a key in the table is one the gateway made: its seal matches what it seals. */
    boolean trusted(EvidenceKeyEntity k) {
        if (blank(k.getKeySeal()) || blank(k.getKeySealKeyId())) {
            return false;
        }
        try {
            if (!k.getWsTenantName().equals(crypto.tenantOfKey(k.getKeySealKeyId()))) {
                return false;
            }
            String expected = seal(crypto.purposeKey(k.getKeySealKeyId(), SEAL_PURPOSE), k.getId(), k.getWsTenantName(),
                    k.getAlg(), k.getPublicJwk(), k.getCreatedAt());
            return MessageDigest.isEqual(expected.getBytes(StandardCharsets.UTF_8),
                    k.getKeySeal().getBytes(StandardCharsets.UTF_8));
        } catch (RuntimeException e) {
            return false;
        }
    }

    static String seal(byte[] key, String id, String tenant, String alg, String publicJwk, LocalDateTime createdAt) {
        List<Object> sealed = List.of(SEAL_FORM, id, tenant, alg, publicJwk,
                createdAt == null ? "" : MICROS.format(createdAt));
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(key, "HmacSHA256"));
            return Base64.getUrlEncoder().withoutPadding().encodeToString(mac.doFinal(CanonicalJson.bytes(sealed)));
        } catch (java.security.GeneralSecurityException e) {
            throw new IllegalStateException("HMAC-SHA256 is not available", e);
        }
    }

    private static String randomId() {
        StringBuilder b = new StringBuilder(8);
        for (int i = 0; i < 8; i++) {
            b.append(ID_CHARS.charAt(RANDOM.nextInt(ID_CHARS.length())));
        }
        return b.toString();
    }

    private static boolean blank(String s) {
        return s == null || s.isBlank();
    }
}
