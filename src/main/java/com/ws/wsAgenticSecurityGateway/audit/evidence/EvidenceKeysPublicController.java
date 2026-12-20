package com.ws.wsAgenticSecurityGateway.audit.evidence;

import org.springframework.http.CacheControl;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.time.Duration;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * A tenant's report-signing public keys (engine plan, build order step 57), active and retired, as a JSON Web Key Set:
 * {@code GET /.well-known/records/keys.json?tenant=<tenant>} (or the tenant header). Public like the token-signing
 * keys, so anyone holding a saved run report file can check its signature without the gateway. Never a private part.
 */
@RestController
public class EvidenceKeysPublicController {

    static final String TENANT_HEADER = "X-WS-Tenant";
    private static final Pattern TENANT = Pattern.compile("[A-Za-z0-9._:@-]{1,255}");

    private final EvidenceKeyService keys;

    public EvidenceKeysPublicController(EvidenceKeyService keys) {
        this.keys = keys;
    }

    @GetMapping(value = "/.well-known/records/keys.json", produces = MediaType.APPLICATION_JSON_VALUE)
    public ResponseEntity<?> keys(@RequestParam(value = "tenant", required = false) String tenant,
                                  @RequestHeader(value = TENANT_HEADER, required = false) String header) {
        String t = tenant != null && !tenant.isBlank() ? tenant.strip() : header != null ? header.strip() : null;
        if (t == null || !TENANT.matcher(t).matches()) {
            return ResponseEntity.status(HttpStatus.BAD_REQUEST).cacheControl(CacheControl.noStore())
                    .body(Map.of("error", "Name the tenant whose keys you want (?tenant=)."));
        }
        return ResponseEntity.ok().cacheControl(CacheControl.maxAge(Duration.ofMinutes(5)))
                .body(keys.jwks(t).toJSONObject());
    }
}
