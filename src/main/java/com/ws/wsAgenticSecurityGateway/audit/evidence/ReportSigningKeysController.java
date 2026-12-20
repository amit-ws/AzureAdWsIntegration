package com.ws.wsAgenticSecurityGateway.audit.evidence;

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
 * The tenant's report-signing keys for a gateway admin (engine plan, build order step 57): which keys sign saved run
 * report files and which only check them now, and rotating the active one. Never a key's private part. Behind the
 * admin sign-in, with the encryption keys: a rotation also needs a recent sign-in and a reason, and is recorded.
 */
@Slf4j
@RestController
@RequestMapping("/api/admin/keys/signing")
public class ReportSigningKeysController {

    static final String NOT_SIGNED_IN = "Sign in as a gateway admin to use this page.";
    static final String NO_REASON = "Say why the key is being rotated: it goes in the record.";
    static final String RACED = "The key was rotated by someone else a moment ago. Refresh to see the new key.";
    private static final Pattern REQUEST_ID = Pattern.compile("[A-Za-z0-9._:-]{1,64}");

    private final EvidenceKeyService keys;
    private final GatewayAuditService audit;

    public ReportSigningKeysController(EvidenceKeyService keys, GatewayAuditService audit) {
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
        List<Map<String, Object>> list = new ArrayList<>();
        for (EvidenceKeyService.KeyView k : keys.keysOf(admin.tenant())) {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("id", k.id());
            row.put("status", k.status());
            row.put("alg", k.alg());
            row.put("createdAt", time(k.createdAt()));
            row.put("createdBy", k.createdBy());
            row.put("reason", k.reason());
            row.put("retiredAt", time(k.retiredAt()));
            row.put("retiredBy", k.retiredBy());
            row.put("trusted", k.trusted());
            list.add(row);
        }
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("keys", list);
        body.put("publicKeys", "/.well-known/records/keys.json?tenant=" + admin.tenant());
        boolean outside = list.stream().anyMatch(r -> Boolean.FALSE.equals(r.get("trusted")));
        body.put("note", list.isEmpty()
                ? "No report-signing key yet: the first is made when a run report is first saved."
                : outside
                ? "A key here wasn't made by the gateway (it was added outside it): it signs and checks nothing and "
                        + "isn't published. Rotate the key, and find out who changed the stored keys."
                : "The active key signs saved run report files. A retired key signs nothing new and still checks "
                        + "what it signed; its public part is kept for good.");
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
        EvidenceKeyService.Rotation r;
        try {
            r = keys.rotate(admin.tenant(), admin.recordedName(), reason);
        } catch (EvidenceKeyService.RotationRacedException raced) {
            return error(HttpStatus.CONFLICT, RACED);
        } catch (RuntimeException e) {
            log.warn("A report-signing key rotation for tenant {} failed ({})", admin.tenant(), e.getMessage());
            return error(HttpStatus.SERVICE_UNAVAILABLE, "The new key couldn't be made, so nothing changed: the "
                    + "gateway couldn't make or store it; the gateway's log says why.");
        }
        audit.auditSigningKeyRotated(admin.tenant(), r.newKeyId(), r.retiredKeyId(), admin.sub(),
                admin.recordedName(), reason, requestId(requestId));
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("newKeyId", r.newKeyId());
        out.put("retiredKeyId", r.retiredKeyId());
        out.put("note", r.retiredKeyId() == null
                ? "Key " + r.newKeyId() + " now signs saved reports."
                : "Key " + r.newKeyId() + " now signs saved reports. Key " + r.retiredKeyId()
                        + " is retired and still checks what it signed.");
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(out);
    }

    private static String time(LocalDateTime t) {
        return t == null ? null : t.toInstant(ZoneOffset.UTC).toString();
    }

    private static String requestId(String requestId) {
        return requestId != null && REQUEST_ID.matcher(requestId.trim()).matches()
                ? requestId.trim() : UUID.randomUUID().toString();
    }

    private static ResponseEntity<Map<String, String>> error(HttpStatus status, String text) {
        return ResponseEntity.status(status).cacheControl(CacheControl.noStore()).body(Map.of("error", text));
    }
}
