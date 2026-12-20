package com.ws.wsAgenticSecurityGateway.audit.evidence;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.common.crypto.TestCrypto;
import com.ws.wsAgenticSecurityGateway.security.admin.AdminActor;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.http.ResponseEntity;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.transaction.support.TransactionOperations;

import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * The report-signing keys on the Keys card (build order step 57): what an admin sees (never a key), rotating with a
 * reason, recorded; and the public keys anyone can fetch to check a saved file.
 */
class ReportSigningKeysControllerTest {

    private static final String TENANT = "acme";
    private final MemoryEvidenceKeys store = new MemoryEvidenceKeys();
    private final EvidenceKeyService keys = new EvidenceKeyService(store.repository, TestCrypto.crypto(),
            TransactionOperations.withoutTransaction(), Clock.systemUTC());
    private final GatewayAuditService audit = mock(GatewayAuditService.class);
    private final ReportSigningKeysController controller = new ReportSigningKeysController(keys, audit);
    private final EvidenceKeysPublicController published = new EvidenceKeysPublicController(keys);

    private static MockHttpServletRequest signedIn() {
        MockHttpServletRequest r = new MockHttpServletRequest();
        r.setAttribute(AdminActor.ATTR, new AdminActor("sub-1", "gw-admin", TENANT));
        return r;
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> body(ResponseEntity<?> r) {
        return (Map<String, Object>) r.getBody();
    }

    @Test
    @DisplayName("only a signed-in admin sees or rotates the keys")
    void signedInOnly() {
        assertThat(controller.view(new MockHttpServletRequest()).getStatusCode().value()).isEqualTo(401);
        assertThat(controller.rotate(new MockHttpServletRequest(), new ReportSigningKeysController.RotateBody("why"),
                null).getStatusCode().value()).isEqualTo(401);
        verify(audit, never()).auditSigningKeyRotated(any(), any(), any(), any(), any(), any(), any());
    }

    @Test
    @DisplayName("the view: each key's id, state, who made it and why; never a key, public or private")
    void view() throws Exception {
        Map<String, Object> empty = body(controller.view(signedIn()));
        assertThat((List<?>) empty.get("keys")).isEmpty();
        assertThat(empty.get("note")).asString().startsWith("No report-signing key yet");

        keys.sign(TENANT, "{}".getBytes(StandardCharsets.UTF_8), "gw-admin");
        keys.sign("globex", "{}".getBytes(StandardCharsets.UTF_8), "other-admin");
        ResponseEntity<?> r = controller.view(signedIn());
        assertThat(r.getHeaders().getCacheControl()).isEqualTo("no-store");
        Map<String, Object> b = body(r);
        assertThat((List<Map<String, Object>>) b.get("keys")).singleElement().satisfies(k -> {
            assertThat(k.get("status")).isEqualTo("ACTIVE");
            assertThat(k.get("alg")).isEqualTo("ES256");
            assertThat(k.get("createdBy")).isEqualTo("gw-admin");
            assertThat(k.get("createdAt")).asString().endsWith("Z");
        });
        assertThat(b.get("publicKeys")).isEqualTo("/.well-known/records/keys.json?tenant=acme");
        String json = new ObjectMapper().writeValueAsString(b);
        assertThat(json).doesNotContain("\"d\"").doesNotContain("\"x\"").doesNotContain("v2:");
    }

    @Test
    @DisplayName("rotating needs a reason (3 to 500 characters), retires the old key, and is recorded with both keys")
    void rotate() {
        String first = keys.sign(TENANT, "{}".getBytes(StandardCharsets.UTF_8), "gw-admin").signature().kid();
        assertThat(controller.rotate(signedIn(), null, null).getStatusCode().value()).isEqualTo(400);
        assertThat(body(controller.rotate(signedIn(), new ReportSigningKeysController.RotateBody(" x "), null))
                .get("error")).isEqualTo(ReportSigningKeysController.NO_REASON);
        assertThat(controller.rotate(signedIn(), new ReportSigningKeysController.RotateBody("x".repeat(501)), null)
                .getStatusCode().value()).isEqualTo(400);

        ResponseEntity<?> r = controller.rotate(signedIn(),
                new ReportSigningKeysController.RotateBody("  Yearly rotation  "), "req-9");
        assertThat(r.getStatusCode().value()).isEqualTo(200);
        String made = (String) body(r).get("newKeyId");
        assertThat(body(r).get("retiredKeyId")).isEqualTo(first);
        assertThat(body(r).get("note")).asString().contains("is retired and still checks what it signed");
        verify(audit).auditSigningKeyRotated(TENANT, made, first, "sub-1", "gw-admin", "Yearly rotation", "req-9");
    }

    @Test
    @DisplayName("a rotation that lost to another one at the same moment is told so (409); a failure changes nothing "
            + "(503); neither is recorded as a rotation")
    void rotateRefused() {
        keys.sign(TENANT, "{}".getBytes(StandardCharsets.UTF_8), "gw-admin");
        when(store.repository.retire(any(), any(), any(), any())).thenReturn(0);
        ResponseEntity<?> raced = controller.rotate(signedIn(), new ReportSigningKeysController.RotateBody("why now"),
                null);
        assertThat(raced.getStatusCode().value()).isEqualTo(409);
        assertThat(body(raced).get("error")).isEqualTo(ReportSigningKeysController.RACED);
        when(store.repository.retire(any(), any(), any(), any())).thenThrow(new IllegalStateException("db down"));
        assertThat(controller.rotate(signedIn(), new ReportSigningKeysController.RotateBody("why now"), null)
                .getStatusCode().value()).isEqualTo(503);
        verify(audit, never()).auditSigningKeyRotated(any(), any(), any(), any(), any(), any(), any());
    }

    @Test
    @DisplayName("the published keys: a tenant's public keys only, named by the query or the tenant header; no tenant "
            + "named is refused")
    void publishedKeys() throws Exception {
        String kid = keys.sign(TENANT, "{}".getBytes(StandardCharsets.UTF_8), "gw-admin").signature().kid();
        ResponseEntity<?> r = published.keys(TENANT, null);
        assertThat(r.getStatusCode().value()).isEqualTo(200);
        String json = new ObjectMapper().writeValueAsString(r.getBody());
        assertThat(json).contains(kid).contains("\"kty\":\"EC\"").doesNotContain("\"d\"");
        assertThat(new ObjectMapper().writeValueAsString(published.keys(null, TENANT).getBody())).contains(kid);
        assertThat(new ObjectMapper().writeValueAsString(published.keys("globex", null).getBody()))
                .doesNotContain(kid);
        assertThat(published.keys(null, null).getStatusCode().value()).isEqualTo(400);
        assertThat(published.keys("bad tenant!", null).getStatusCode().value()).isEqualTo(400);
        verify(audit, never()).auditSigningKeyRotated(eq(TENANT), any(), any(), any(), any(), any(), any());
    }
}
