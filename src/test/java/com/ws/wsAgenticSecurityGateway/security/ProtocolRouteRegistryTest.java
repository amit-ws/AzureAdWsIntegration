package com.ws.wsAgenticSecurityGateway.security;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Pins the security-critical matching logic: only paths under a registered protocol prefix are treated as
 * data-plane traffic (and thus authenticated). A path an adapter has NOT registered must NOT match, and an
 * unregistered new prefix (e.g. a future {@code /a2a}) must be matched only once its adapter registers it.
 */
class ProtocolRouteRegistryTest {

    private final ProtocolRouteRegistry registry = new ProtocolRouteRegistry();

    @Test
    void registeredPrefixMatchesItsPaths() {
        registry.registerProtectedPrefix("/mcp");
        registry.registerProtectedPrefix("/stateless/mcp");

        assertThat(registry.isProtected("/mcp")).isTrue();
        assertThat(registry.isProtected("/mcp/anything")).isTrue();
        assertThat(registry.isProtected("/stateless/mcp")).isTrue();
    }

    @Test
    void unregisteredPathIsNotProtected() {
        registry.registerProtectedPrefix("/mcp");

        assertThat(registry.isProtected("/a2a")).isFalse();
        assertThat(registry.isProtected("/api/admin/agents")).isFalse();
        assertThat(registry.isProtected("/")).isFalse();
    }

    @Test
    void newAdapterIsProtectedOnlyAfterItRegisters() {
        assertThat(registry.isProtected("/a2a/skill")).isFalse();   // before registration → not matched
        registry.registerProtectedPrefix("/a2a");
        assertThat(registry.isProtected("/a2a/skill")).isTrue();    // after registration → matched
    }

    /** A request as the server routes it: the address as sent, and the decoded path the servlet was chosen by. */
    private static MockHttpServletRequest routed(String sent, String servletPath, String pathInfo) {
        MockHttpServletRequest request = new MockHttpServletRequest("POST", sent);
        request.setServletPath(servletPath);
        request.setPathInfo(pathInfo);
        return request;
    }

    @Test
    @DisplayName("a request is protected by the path the server routes it by, however its address was spelled (found "
            + "by the M1 review: an encoded letter skipped the sign-in check, the address as sent matching no prefix)")
    void anAddressSpelledDifferentlyIsStillProtected() {
        registry.registerProtectedPrefix("/mcp");
        registry.registerProtectedPrefix("/stateless/mcp");
        registry.registerProtectedPrefix("/a2a");

        assertThat(registry.isProtected(routed("/stateless/%6Dcp/stateless/mcp", "/stateless/mcp", "/stateless/mcp")))
                .isTrue();
        assertThat(registry.isProtected(routed("/%6Dcp", "/mcp", null))).isTrue();
        assertThat(registry.isProtected(routed("/%61%32a", "/a2a", null))).isTrue();
        assertThat(registry.isProtected(routed("/mcp", "/mcp", null))).as("as before").isTrue();
        assertThat(registry.isProtected(routed("/api/admin/agents", "/api/admin/agents", null))).isFalse();
        assertThat(registry.isProtected(routed("/api/%61dmin", "/api/admin", null))).isFalse();
    }

    @Test
    void handlesNullAndBlankSafely() {
        registry.registerProtectedPrefix(null);
        registry.registerProtectedPrefix("  ");
        assertThat(registry.prefixes()).isEmpty();
        assertThat(registry.isProtected((String) null)).isFalse();
        assertThat(registry.isProtected((jakarta.servlet.http.HttpServletRequest) null)).isFalse();
    }
}
