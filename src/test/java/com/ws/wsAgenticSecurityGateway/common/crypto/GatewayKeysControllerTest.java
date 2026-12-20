package com.ws.wsAgenticSecurityGateway.common.crypto;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.security.admin.AdminActor;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.http.ResponseEntity;
import org.springframework.mock.web.MockHttpServletRequest;

import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/** The Keys card's routes: what an admin sees of the keys, and rotating the tenant's key (build order step 55). */
class GatewayKeysControllerTest {

    private static final String TENANT = "acme";
    private final MemoryDataKeyStore store = new MemoryDataKeyStore();
    private final KeyRing ring = TestCrypto.ring(store, "an-old-setting");
    private final GatewayAuditService audit = mock(GatewayAuditService.class);
    private final GatewayKeysController controller = new GatewayKeysController(ring, audit);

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
    @DisplayName("only a signed-in admin sees the keys, and only their own tenant's")
    void signedInOnly() {
        assertThat(controller.view(new MockHttpServletRequest()).getStatusCode().value()).isEqualTo(401);
        assertThat(controller.rotate(new MockHttpServletRequest(), new GatewayKeysController.RotateBody("why"), null)
                .getStatusCode().value()).isEqualTo(401);
        ring.activeKeyId("globex");
        ring.activeKeyId(TENANT);
        Map<String, Object> b = body(controller.view(signedIn()));
        assertThat((List<?>) b.get("keys")).hasSize(1);
    }

    @Test
    @DisplayName("the view: where the root key is, each key's id, state and age, and never a key, wrapped or not")
    void view() throws Exception {
        String id = ring.activeKeyId(TENANT);
        ResponseEntity<?> r = controller.view(signedIn());
        assertThat(r.getStatusCode().value()).isEqualTo(200);
        assertThat(r.getHeaders().getCacheControl()).isEqualTo("no-store");
        Map<String, Object> b = body(r);
        @SuppressWarnings("unchecked")
        Map<String, Object> root = (Map<String, Object>) b.get("root");
        assertThat(root.get("kind")).isEqualTo("FILE");
        assertThat(root.get("id")).isEqualTo(TestCrypto.root().id());
        assertThat(root.get("development")).isEqualTo(false);
        assertThat(b.get("previousRoot")).isNull();
        assertThat(b.get("oldKey")).isEqualTo(true);
        @SuppressWarnings("unchecked")
        Map<String, Object> key = ((List<Map<String, Object>>) b.get("keys")).get(0);
        assertThat(key.get("id")).isEqualTo(id);
        assertThat(key.get("status")).isEqualTo("ACTIVE");
        assertThat((String) key.get("createdAt")).endsWith("Z");
        assertThat(key.get("wrappedBy")).isEqualTo(TestCrypto.root().id());
        String json = new ObjectMapper().writeValueAsString(b);
        assertThat(json).doesNotContain(store.raw(id).getWrapped()).doesNotContain(store.raw(id).getCheckMac())
                .doesNotContain("an-old-setting");
        assertThat((String) b.get("note")).contains("retired key still opens");
    }

    @Test
    @DisplayName("rotating: a reason is required; the new and retired ids come back; the change is recorded")
    void rotate() {
        String old = ring.activeKeyId(TENANT);
        assertThat(controller.rotate(signedIn(), null, null).getStatusCode().value()).isEqualTo(400);
        assertThat(controller.rotate(signedIn(), new GatewayKeysController.RotateBody(" x "), null)
                .getStatusCode().value()).isEqualTo(400);
        assertThat(controller.rotate(signedIn(), new GatewayKeysController.RotateBody("x".repeat(501)), null)
                .getStatusCode().value()).isEqualTo(400);
        verify(audit, never()).auditGatewayKeyRotated(any(), any(), any(), any(), any(), any(), any());

        ResponseEntity<?> r = controller.rotate(signedIn(), new GatewayKeysController.RotateBody("quarterly rotation"),
                "req-1");
        assertThat(r.getStatusCode().value()).isEqualTo(200);
        Map<String, Object> b = body(r);
        assertThat(b.get("retiredKeyId")).isEqualTo(old);
        assertThat(b.get("newKeyId")).isEqualTo(ring.activeKeyId(TENANT)).isNotEqualTo(old);
        assertThat((String) b.get("note")).contains("still opens what it sealed");
        verify(audit).auditGatewayKeyRotated(eq(TENANT), eq((String) b.get("newKeyId")), eq(old), eq("sub-1"),
                eq("gw-admin"), eq("quarterly rotation"), eq("req-1"));
        assertThat(store.raw(old).getRetiredBy()).isEqualTo("gw-admin");
    }

    @Test
    @DisplayName("a rotation that loses a race is a 409; a key service failure is a 503 that changes nothing")
    void failures() {
        KeyRing racing = mock(KeyRing.class);
        when(racing.rotate(anyString(), anyString(), anyString()))
                .thenThrow(new DataKeyStore.ActiveKeyTakenException("raced"));
        GatewayKeysController c = new GatewayKeysController(racing, audit);
        assertThat(c.rotate(signedIn(), new GatewayKeysController.RotateBody("why now"), null).getStatusCode().value())
                .isEqualTo(409);

        KeyRing vaultDown = mock(KeyRing.class);
        when(vaultDown.rotate(anyString(), anyString(), anyString()))
                .thenThrow(new AzureKeyVaultRootKey.KeyVaultException("Key Vault is limiting calls; try again shortly"));
        ResponseEntity<?> r = new GatewayKeysController(vaultDown, audit)
                .rotate(signedIn(), new GatewayKeysController.RotateBody("why now"), null);
        assertThat(r.getStatusCode().value()).isEqualTo(503);
        assertThat(r.getBody().toString()).contains("Key Vault is limiting calls");

        KeyRing dbDown = mock(KeyRing.class);
        when(dbDown.rotate(anyString(), anyString(), anyString()))
                .thenThrow(new IllegalStateException("could not execute statement [insert into gateway_data_key ...]"));
        ResponseEntity<?> d = new GatewayKeysController(dbDown, audit)
                .rotate(signedIn(), new GatewayKeysController.RotateBody("why now"), null);
        assertThat(d.getStatusCode().value()).isEqualTo(503);
        assertThat(d.getBody().toString()).doesNotContain("gateway_data_key").contains("nothing changed");
        verify(audit, never()).auditGatewayKeyRotated(any(), any(), any(), any(), any(), any(), any());
    }

    @Test
    @DisplayName("a tenant with no key yet is told one is made when first needed")
    void noKeyYet() {
        Map<String, Object> b = body(controller.view(signedIn()));
        assertThat((List<?>) b.get("keys")).isEmpty();
        assertThat((String) b.get("note")).contains("made the first time");
    }
}
