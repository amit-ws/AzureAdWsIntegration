package com.ws.wsAgenticSecurityGateway.security.admin;

import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.security.ClientAddress;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.security.oauth2.jwt.Jwt;

import java.time.Instant;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;

/** Build order step 2: what a machine sign-in may do, how it is named, and its one record per sign-in. */
class MachineSignInTest {

    private static final Instant ISSUED = Instant.parse("2026-12-19T10:00:00Z");
    private static final Instant ENDS = Instant.parse("2026-12-19T10:05:00Z");

    private final GatewayAuditService audit = mock(GatewayAuditService.class);
    private final MachineSignInRecord record = new MachineSignInRecord(audit, ClientAddress.loopbackOnly());

    private static Jwt pass(String id) {
        return Jwt.withTokenValue("t").header("alg", "RS256").subject("svc-1").claim("azp", "ws-demo-tools")
                .jti(id).issuedAt(ISSUED).expiresAt(ENDS).build();
    }

    private static MockHttpServletRequest call(String method, String path) {
        MockHttpServletRequest request = new MockHttpServletRequest(method, path);
        request.setServletPath(path); // as the gateway's dispatcher, mapped at "/", gives it
        request.setRemoteAddr("127.0.0.1");
        return request;
    }

    private void writes(int times) {
        verify(audit, times(times)).auditAdminMachineSignedIn(any(), any(), any(), any(), any(), any(), any(), any());
    }

    @Test
    @DisplayName("one record per sign-in, naming the client, tenant, address and its first call")
    void oncePerSignIn() {
        record.used(pass("j1"), "amitdev.local", call("POST", "/api/admin/policies"));
        record.used(pass("j1"), "amitdev.local", call("GET", "/api/admin/audit/logs"));
        record.used(pass("j2"), "amitdev.local", call("GET", "/api/admin/audit/logs"));
        verify(audit).auditAdminMachineSignedIn("ws-demo-tools", "svc-1", "amitdev.local", "127.0.0.1", "POST",
                "/api/admin/policies", ISSUED, ENDS);
        writes(2);
    }

    @Test
    @DisplayName("a record that couldn't be written is tried again on the next call")
    void triedAgain() {
        doThrow(new IllegalStateException("queue full")).doNothing().when(audit)
                .auditAdminMachineSignedIn(any(), any(), any(), any(), any(), any(), any(), any());
        record.used(pass("j1"), "t", call("GET", "/a"));
        record.used(pass("j1"), "t", call("GET", "/a"));
        record.used(pass("j1"), "t", call("GET", "/a"));
        writes(2);
    }

    @Test
    @DisplayName("it remembers a bounded number of sign-ins, the oldest forgotten first")
    void bounded() {
        for (int i = 0; i <= MachineSignInRecord.REMEMBERED; i++) {
            record.used(pass("j" + i), "t", call("GET", "/a"));
        }
        record.used(pass("j0"), "t", call("GET", "/a"));
        record.used(pass("j" + MachineSignInRecord.REMEMBERED), "t", call("GET", "/a"));
        writes(MachineSignInRecord.REMEMBERED + 2);
    }

    @Test
    @DisplayName("nothing is written without a sign-in")
    void none() {
        record.used(null, "t", call("GET", "/a"));
        verifyNoInteractions(audit);
    }

    @Test
    @DisplayName("records name a machine as its client, a person by user name")
    void names() {
        assertThat(new AdminActor("svc-1", "service-account-ws-demo-tools", "t", "ws-demo-tools", true).recordedName())
                .isEqualTo("ws-demo-tools (machine)");
        assertThat(new AdminActor("s", "gw-admin", "t").recordedName()).isEqualTo("gw-admin");
        assertThat(new AdminActor("s", null, "t").recordedName()).isEqualTo("s");
        assertThat(new AdminActor("s", "svc", "t", null, true).recordedName()).isEqualTo("svc");
    }

    @Test
    @DisplayName("a machine may use only the demo tools' routes")
    void machineRoutes() {
        String[][] allowed = {{"GET", "/api/admin/policies"}, {"GET", "/api/admin/policies/p-1"},
                {"POST", "/api/admin/policies"}, {"POST", "/api/admin/policies/test"}, {"PUT", "/api/admin/policies/p-1"},
                {"DELETE", "/api/admin/policies/p-1"}, {"GET", "/api/admin/capability-profiles/agent-access/a-1"},
                {"POST", "/api/admin/capability-profiles"}, {"DELETE", "/api/admin/capability-profiles/c-1"},
                {"POST", "/api/admin/capability-profiles/c-1/assign/a-1"},
                {"DELETE", "/api/admin/capability-profiles/c-1/assign/a-1"}, {"GET", "/api/admin/agents"},
                {"GET", "/api/admin/audit/logs"}, {"GET", "/api/admin/mcp-servers"},
                {"POST", "/api/admin/mcp-servers/broker/reconnect"}};
        String[][] refused = {{"PUT", "/api/admin/intent/mode"}, {"GET", "/api/admin/intent/mode"},
                {"POST", "/api/admin/auth-config"}, {"GET", "/api/admin/auth-config"},
                {"POST", "/api/admin/human-users/u-1/block"}, {"GET", "/api/admin/human-users"},
                {"DELETE", "/api/admin/agents/a-1"}, {"POST", "/api/admin/mcp-servers"},
                {"DELETE", "/api/admin/mcp-servers/broker"}, {"POST", "/api/admin/policies/chat"},
                {"POST", "/api/admin/policies/reload"}, {"PUT", "/api/admin/capability-profiles/c-1"},
                {"POST", "/api/admin/capability-profiles/chat"}, {"GET", "/api/admin/compliance/report"}};
        for (String[] r : allowed) {
            assertThat(AdminRoutes.MACHINE.matches(call(r[0], r[1]))).as(r[0] + " " + r[1]).isTrue();
        }
        for (String[] r : refused) {
            assertThat(AdminRoutes.MACHINE.matches(call(r[0], r[1]))).as(r[0] + " " + r[1]).isFalse();
        }
    }

    @Test
    @DisplayName("the admin chain covers every admin call that sends a bearer sign-in, and no other open call")
    void signedInCalls() {
        MockHttpServletRequest sent = call("GET", "/api/admin/audit/logs");
        sent.addHeader("Authorization", "Bearer x.y.z");
        MockHttpServletRequest lower = call("GET", "/api/admin/dashboard/summary");
        lower.addHeader("Authorization", "bearer x.y.z");
        MockHttpServletRequest basic = call("GET", "/api/admin/dashboard/summary");
        basic.addHeader("Authorization", "Basic abc");
        MockHttpServletRequest elsewhere = call("GET", "/api/tasks/trace");
        elsewhere.addHeader("Authorization", "Bearer x.y.z");
        assertThat(AdminRoutes.CHAIN.matches(sent)).isTrue();
        assertThat(AdminRoutes.CHAIN.matches(lower)).isTrue();
        assertThat(AdminRoutes.CHAIN.matches(basic)).isFalse();
        assertThat(AdminRoutes.CHAIN.matches(call("GET", "/api/admin/audit/logs"))).isFalse();
        assertThat(AdminRoutes.CHAIN.matches(elsewhere)).isFalse();
        assertThat(AdminRoutes.CHAIN.matches(call("PUT", "/api/admin/intent/mode"))).isTrue();
        // since build order step 3, with or without a sign-in
        assertThat(AdminRoutes.CHAIN.matches(call("GET", "/api/admin/policies"))).isTrue();
        assertThat(AdminRoutes.CHAIN.matches(call("GET", "/api/admin/policies/stats"))).isTrue();
        assertThat(AdminRoutes.CHAIN.matches(call("GET", "/api/admin/custom-attributes"))).isTrue();
        assertThat(AdminRoutes.CHAIN.matches(call("DELETE", "/api/admin/capability-profiles/p-1/assign/a-1"))).isTrue();
        assertThat(AdminRoutes.CHAIN.matches(call("GET", "/api/admin/policies-old"))).isFalse();
        // since build order step 4, with or without a sign-in
        for (String route : java.util.List.of("/api/admin/mcp-servers", "/api/admin/mcp-servers/broker",
                "/api/mcp/servers", "/api/mcp/servers/broker/tools", "/api/admin/agents", "/api/admin/agents/sessions/live",
                "/api/admin/a2a/agents", "/api/admin/nhis/summary", "/api/admin/human-users", "/api/admin/sts/keys",
                "/api/admin/access-graph", "/api/admin/dashboard/in-flight")) {
            assertThat(AdminRoutes.CHAIN.matches(call("GET", route))).as(route).isTrue();
        }
        assertThat(AdminRoutes.CHAIN.matches(call("GET", "/api/admin/dashboard/summary"))).isFalse();
        assertThat(AdminRoutes.CHAIN.matches(call("GET", "/api/admin/dashboard/in-flightx"))).isFalse();
        assertThat(AdminRoutes.CHAIN.matches(call("POST", "/api/mcp/servers/broker/tools/broker_place_order"))).isTrue();
        assertThat(AdminRoutes.CHAIN.matches(call("GET", "/api/mcpx/servers"))).isFalse();
        assertThat(AdminRoutes.CHAIN.matches(call("GET", "/mcp"))).isFalse();
        assertThat(AdminRoutes.CHAIN.matches(call("GET", "/.well-known/sts/jwks.json"))).isFalse();
    }
}
