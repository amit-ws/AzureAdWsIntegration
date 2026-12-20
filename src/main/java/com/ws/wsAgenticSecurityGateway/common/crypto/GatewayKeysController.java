package com.ws.wsAgenticSecurityGateway.common.crypto;

import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.security.admin.AdminActor;
import jakarta.servlet.http.HttpServletRequest;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.regex.Pattern;

/**
 * The gateway's encryption keys for a gateway admin (engine plan, build order step 55): where the customer's root key
 * is, the tenant's data keys, and rotating them. Never a key itself, wrapped or not. Behind the admin sign-in; a
 * rotation also needs a recent sign-in (checked before it gets here), a reason, and is recorded in the audit log.
 */
@Slf4j
@RestController
@RequestMapping("/api/admin/keys")
public class GatewayKeysController {

    static final String NOT_SIGNED_IN = "Sign in as a gateway admin to use this page.";
    static final String NO_REASON = "Say why the key is being rotated: it goes in the record.";
    static final String RACED = "The key was rotated by someone else a moment ago. Refresh to see the new key.";
    private static final Pattern REQUEST_ID = Pattern.compile("[A-Za-z0-9._:-]{1,64}");

    private final KeyRing keys;
    private final GatewayAuditService audit;

    public GatewayKeysController(KeyRing keys, GatewayAuditService audit) {
        this.keys = keys;
        this.audit = audit;
    }

    /** What an admin sends to rotate: why. */
    public record RotateBody(String reason) {
    }

    @GetMapping
    public ResponseEntity<?> view(HttpServletRequest request) {
        AdminActor admin = AdminActor.of(request);
        if (admin == null) {
            return error(HttpStatus.UNAUTHORIZED, NOT_SIGNED_IN);
        }
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("root", root(keys.root()));
        KeyRing.RootView previous = keys.previousRoot();
        body.put("previousRoot", previous == null ? null : root(previous));
        body.put("oldKey", keys.hasOldKey());
        List<Map<String, Object>> list = new ArrayList<>();
        for (KeyRing.KeyView k : keys.keysOf(admin.tenant())) {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("id", k.id());
            row.put("status", k.status());
            row.put("createdAt", time(k.createdAt()));
            row.put("createdBy", k.createdBy());
            row.put("reason", k.reason());
            row.put("retiredAt", time(k.retiredAt()));
            row.put("retiredBy", k.retiredBy());
            row.put("wrappedBy", k.rootKeyId());
            row.put("rewrappedAt", time(k.rewrappedAt()));
            list.add(row);
        }
        body.put("keys", list);
        body.put("note", note(list, keys.hasOldKey()));
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(body);
    }

    @PostMapping("/rotate")
    public ResponseEntity<?> rotate(HttpServletRequest request, @RequestBody(required = false) RotateBody body,
                                    @RequestHeader(value = "X-Request-Id", required = false) String requestId) {
        AdminActor admin = AdminActor.of(request);
        if (admin == null) {
            return error(HttpStatus.UNAUTHORIZED, NOT_SIGNED_IN);
        }
        String reason = body == null || body.reason() == null ? "" : body.reason().strip();
        if (reason.length() < 3) {
            return error(HttpStatus.BAD_REQUEST, NO_REASON);
        }
        if (reason.length() > 500) {
            return error(HttpStatus.BAD_REQUEST, "Keep the reason under 500 characters.");
        }
        KeyRing.Rotation r;
        try {
            r = keys.rotate(admin.tenant(), admin.recordedName(), reason);
        } catch (DataKeyStore.ActiveKeyTakenException raced) {
            return error(HttpStatus.CONFLICT, RACED);
        } catch (RuntimeException e) {
            log.warn("A key rotation for tenant {} failed ({})", admin.tenant(), e.getMessage());
            return error(HttpStatus.SERVICE_UNAVAILABLE, "The new key couldn't be made, so nothing changed: "
                    + plain(e) + ".");
        }
        audit.auditGatewayKeyRotated(admin.tenant(), r.newKeyId(), r.retiredKeyId(), admin.sub(),
                admin.recordedName(), reason, requestId(requestId));
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("newKeyId", r.newKeyId());
        out.put("retiredKeyId", r.retiredKeyId());
        out.put("note", r.retiredKeyId() == null
                ? "Key " + r.newKeyId() + " now seals new records."
                : "Key " + r.newKeyId() + " now seals new records. Key " + r.retiredKeyId()
                        + " is retired and still opens what it sealed.");
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(out);
    }

    private static Map<String, Object> root(KeyRing.RootView v) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("kind", v.kind());
        m.put("source", switch (v.kind()) {
            case "AZURE_KEY_VAULT" -> "Azure Key Vault (the key never leaves the vault)";
            case "ENVIRONMENT" -> "An environment variable";
            default -> v.development() ? "A development key file, for local development only" : "A file";
        });
        m.put("where", v.where());
        m.put("id", v.id());
        m.put("development", v.development());
        return m;
    }

    static String note(List<Map<String, Object>> list, boolean oldKey) {
        String base = list.isEmpty()
                ? "This tenant has no encryption key yet: one is made the first time something is sealed."
                : "The active key encrypts and seals what's new. A retired key still opens and checks what it sealed.";
        return oldKey ? base + " The old key setting opens only what was sealed before keys had ids." : base;
    }

    private static String time(LocalDateTime t) {
        return t == null ? null : t.toInstant(ZoneOffset.UTC).toString();
    }

    /** Key Vault's own refusals are said in plain words; anything else (a database error, say) isn't repeated. */
    private static String plain(RuntimeException e) {
        if (e instanceof AzureKeyVaultRootKey.KeyVaultException && e.getMessage() != null) {
            return e.getMessage();
        }
        return "the gateway couldn't make or store it; the gateway's log says why";
    }

    private static String requestId(String requestId) {
        return requestId != null && REQUEST_ID.matcher(requestId.trim()).matches()
                ? requestId.trim() : UUID.randomUUID().toString();
    }

    private static ResponseEntity<Map<String, String>> error(HttpStatus status, String text) {
        return ResponseEntity.status(status).cacheControl(CacheControl.noStore()).body(Map.of("error", text));
    }
}
