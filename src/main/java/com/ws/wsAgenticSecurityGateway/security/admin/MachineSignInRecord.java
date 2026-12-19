package com.ws.wsAgenticSecurityGateway.security.admin;

import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.security.ClientAddress;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.stereotype.Component;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;

/**
 * Writes one record per sign-in a machine client uses on the admin routes (build order step 2), so the records name
 * the machine behind the demo tools' calls. Its sign-ins last minutes, so a tool that runs for an hour leaves a handful
 * of records, not one per call. Sign-ins already recorded are remembered by their id, the oldest forgotten first.
 */
@Component
public class MachineSignInRecord {

    static final int REMEMBERED = 4096;

    private final GatewayAuditService audit;
    private final ClientAddress clientAddress;
    private final Set<String> recorded = Collections.newSetFromMap(Collections.synchronizedMap(
            new LinkedHashMap<>(256, 0.75f, false) {
                @Override
                protected boolean removeEldestEntry(Map.Entry<String, Boolean> eldest) {
                    return size() > REMEMBERED;
                }
            }));

    public MachineSignInRecord(GatewayAuditService audit, ClientAddress clientAddress) {
        this.audit = audit;
        this.clientAddress = clientAddress;
    }

    /** Record this sign-in's first use; later calls with the same sign-in add nothing. */
    public void used(Jwt jwt, String tenant, HttpServletRequest request) {
        if (jwt == null) {
            return;
        }
        String key = jwt.getId() != null && !jwt.getId().isBlank() ? jwt.getId()
                : jwt.getSubject() + "@" + jwt.getIssuedAt();
        if (!recorded.add(key)) {
            return;
        }
        try {
            audit.auditAdminMachineSignedIn(jwt.getClaimAsString("azp"), jwt.getSubject(), tenant,
                    clientAddress != null ? clientAddress.of(request) : null,
                    request != null ? request.getMethod() : null, request != null ? request.getRequestURI() : null,
                    jwt.getIssuedAt(), jwt.getExpiresAt());
        } catch (RuntimeException e) {
            recorded.remove(key); // not written: let the next call try again
        }
    }
}
