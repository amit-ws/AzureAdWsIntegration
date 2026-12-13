package com.ws.wsAgenticSecurityGateway.security.admin;

import com.ws.wsAgenticSecurityGateway.authConfig.repository.GatewayAuthConfigRepository;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verifyNoInteractions;

/**
 * The first-sign-in setup check (M1 final review and the check of its fixes): the connection itself must come from this
 * machine, and no forwarding header may name anywhere else, whichever proxies the gateway is set to trust. So a proxy on
 * this machine that passes on a caller from elsewhere is refused, and an address written in a header can refuse a setup
 * change but never allow one.
 */
class AdminBootstrapTest {

    private final GatewayAuthConfigRepository repository = mock(GatewayAuthConfigRepository.class);
    private final AdminBootstrap bootstrap = new AdminBootstrap(repository, new AdminProperties(), "none");

    private static MockHttpServletRequest from(String address, String... headerAndValue) {
        MockHttpServletRequest request = new MockHttpServletRequest("PUT", "/api/admin/auth-config");
        request.setRemoteAddr(address);
        for (int i = 0; i + 1 < headerAndValue.length; i += 2) {
            request.addHeader(headerAndValue[i], headerAndValue[i + 1]);
        }
        return request;
    }

    @Test
    @DisplayName("a caller elsewhere that writes this machine's address as the one forwarded for is refused, and the "
            + "settings aren't even read")
    void aForwardedAddressNeverAllowsTheSetup() {
        assertThat(bootstrap.allows(from("10.1.2.3", "X-Forwarded-For", "127.0.0.1"))).isFalse();
        verifyNoInteractions(repository);
    }

    @Test
    @DisplayName("a proxy on this machine passing on a caller from elsewhere is refused, in whichever header it names "
            + "them, with no proxy listed")
    void aLocalProxyPassingOnACallerFromElsewhereIsRefused() {
        assertThat(bootstrap.allows(from("127.0.0.1", "X-Forwarded-For", "203.0.113.9"))).isFalse();
        assertThat(bootstrap.allows(from("127.0.0.1", "X-Real-IP", "203.0.113.9"))).isFalse();
        assertThat(bootstrap.allows(from("127.0.0.1", "Forwarded", "for=203.0.113.9;proto=https"))).isFalse();
        assertThat(bootstrap.allows(from("127.0.0.1", "X-Forwarded-For", "unknown"))).isFalse();
        verifyNoInteractions(repository);
    }

    @Test
    @DisplayName("a sidecar in the same pod that connects from 127.0.0.6, as Istio's does, and names no caller, is refused")
    void aSidecarIsNotThisMachine() {
        assertThat(bootstrap.allows(from("127.0.0.6"))).isFalse();
        assertThat(bootstrap.allows(from("127.0.0.1", "X-Forwarded-For", "127.0.0.1,"))).isFalse();
        verifyNoInteractions(repository);
    }

    @Test
    @DisplayName("from this machine, naming no other, while no sign-in is set up: allowed, however a local proxy writes "
            + "this machine's address")
    void fromThisMachine() {
        assertThat(bootstrap.allows(from("127.0.0.1"))).isTrue();
        assertThat(bootstrap.allows(from("::1"))).isTrue();
        assertThat(bootstrap.allows(from("127.0.0.1", "X-Forwarded-For", "::ffff:127.0.0.1"))).isTrue();
        assertThat(bootstrap.allows(from("127.0.0.1", "Forwarded", "for=\"[::1]:4711\""))).isTrue();
    }
}
