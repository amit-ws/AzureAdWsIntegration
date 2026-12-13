package com.ws.wsAgenticSecurityGateway.security;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.boot.env.YamlPropertySourceLoader;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.core.env.PropertySource;
import org.springframework.core.io.ClassPathResource;
import org.springframework.mock.env.MockEnvironment;
import org.springframework.mock.web.MockHttpServletRequest;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * The address a request came from, for the gateway's records (M1, fifth review). The first X-Forwarded-For address was
 * taken as written, so a sender chose the address their own requests were recorded with, and a long one stopped their
 * session being registered. Now a client's own X-Forwarded-For is ignored, the header is read from the right past the
 * proxies the gateway trusts, and nothing that isn't an IP address is recorded or looked up.
 */
class ClientAddressTest {

    private final ClientAddress loopbackOnly = ClientAddress.loopbackOnly();

    private static MockHttpServletRequest from(String peer, String... forwarded) {
        MockHttpServletRequest request = new MockHttpServletRequest("POST", "/mcp");
        request.setRemoteAddr(peer);
        for (String header : forwarded) {
            request.addHeader("X-Forwarded-For", header);
        }
        return request;
    }

    @Test
    @DisplayName("a direct connection is recorded as itself, whatever its X-Forwarded-For says")
    void aDirectConnectionsOwnHeaderIsIgnored() {
        assertThat(loopbackOnly.of(from("198.51.100.7", "10.0.0.5"))).isEqualTo("198.51.100.7");
        assertThat(loopbackOnly.of(from("198.51.100.7"))).isEqualTo("198.51.100.7");
    }

    @Test
    @DisplayName("behind a trusted proxy, the address that proxy forwarded for is recorded, read from the right")
    void behindATrustedProxyTheForwardedAddressIsRecorded() {
        assertThat(loopbackOnly.of(from("127.0.0.1", "203.0.113.9"))).isEqualTo("203.0.113.9");
        // a client that put its own entry first can't choose: the proxy's entry, nearest the gateway, stands
        assertThat(loopbackOnly.of(from("127.0.0.1", "10.0.0.5, 203.0.113.9"))).isEqualTo("203.0.113.9");
        assertThat(loopbackOnly.of(from("::1", "10.0.0.5", "203.0.113.9"))).isEqualTo("203.0.113.9");
    }

    @Test
    @DisplayName("each trusted proxy on the way is passed over, as configured by address or range")
    void trustedProxiesArePassedOver() {
        ClientAddress behindIngress = new ClientAddress("127.0.0.1, 10.20.0.0/16, fd00::/8");

        assertThat(behindIngress.of(from("10.20.3.4", "198.51.100.7, 10.20.9.9"))).isEqualTo("198.51.100.7");
        assertThat(behindIngress.of(from("fd12::1", "2001:db8::5"))).isEqualTo("2001:db8::5");
        assertThat(behindIngress.of(from("10.21.0.1", "198.51.100.7"))).as("outside the range: a direct client")
                .isEqualTo("10.21.0.1");
        assertThat(behindIngress.of(from("10.20.3.4", "10.20.1.1"))).as("all trusted: the farthest one")
                .isEqualTo("10.20.1.1");
    }

    @ParameterizedTest
    @ValueSource(strings = {"999999999999999999999999999999999999999999999999999999999999999999999999",
            "unknown", "example.com", "10.0.0.5; DROP TABLE x", "1.2.3", "300.1.1.1", "fe80::1%eth0", "::ffff:zz",
            "a.b.c.d", "_hidden"})
    @DisplayName("an entry that isn't an IP address is never recorded or looked up: the nearest address the gateway "
            + "can vouch for stands")
    void anEntryThatIsntAnAddressIsNeverRecorded(String garbage) {
        assertThat(loopbackOnly.of(from("127.0.0.1", garbage))).isEqualTo("127.0.0.1");
        assertThat(loopbackOnly.of(from("127.0.0.1", "198.51.100.7, " + garbage))).isEqualTo("127.0.0.1");
    }

    @Test
    @DisplayName("ports and brackets some proxies add are read past")
    void portsAndBracketsAreReadPast() {
        assertThat(loopbackOnly.of(from("127.0.0.1", "203.0.113.9:51234"))).isEqualTo("203.0.113.9");
        assertThat(loopbackOnly.of(from("127.0.0.1", "[2001:db8::5]:443"))).isEqualTo("2001:db8::5");
        assertThat(loopbackOnly.of(from("127.0.0.1", "[2001:db8::5]"))).isEqualTo("2001:db8::5");
    }

    @Test
    @DisplayName("what's recorded always fits its column")
    void whatsRecordedAlwaysFits() {
        String longest = "ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255";
        assertThat(loopbackOnly.of(from("127.0.0.1", longest))).isEqualTo(longest).hasSizeLessThanOrEqualTo(64);
        assertThat(loopbackOnly.of(from("127.0.0.1", "1".repeat(4000)))).isEqualTo("127.0.0.1");
    }

    @Test
    @DisplayName("a trusted proxy that isn't an address or range stops the gateway starting, with what's wrong")
    void aBadTrustedProxyIsRefusedAtStart() {
        assertThatThrownBy(() -> new ClientAddress("127.0.0.1, proxy.internal"))
                .isInstanceOf(IllegalArgumentException.class).hasMessageContaining("proxy.internal");
        assertThatThrownBy(() -> new ClientAddress("10.0.0.0/33"))
                .isInstanceOf(IllegalArgumentException.class).hasMessageContaining("10.0.0.0/33");
    }

    @Test
    @DisplayName("with no proxy trusted, every request is recorded as its own connection")
    void noProxyTrusted() {
        assertThat(new ClientAddress("").of(from("127.0.0.1", "203.0.113.9"))).isEqualTo("127.0.0.1");
    }

    @Test
    @DisplayName("out of the box no proxy is trusted: a forwarded address is never believed, even from this machine, "
            + "until a proxy is listed")
    void outOfTheBoxNoProxyIsTrusted() {
        new ApplicationContextRunner().withUserConfiguration(ClientAddress.class).run(context -> {
            ClientAddress addresses = context.getBean(ClientAddress.class);
            assertThat(addresses.of(from("127.0.0.1", "203.0.113.9"))).isEqualTo("127.0.0.1");
            assertThat(addresses.of(from("::1", "10.20.0.5"))).isEqualTo("::1");
        });
        new ApplicationContextRunner().withUserConfiguration(ClientAddress.class)
                .withPropertyValues("ws.gateway.trusted-proxies=127.0.0.1").run(context ->
                        assertThat(context.getBean(ClientAddress.class).of(from("127.0.0.1", "203.0.113.9")))
                                .isEqualTo("203.0.113.9"));
    }

    @Test
    @DisplayName("as shipped, the settings trust no proxy, so a forwarded address is never believed until one is listed")
    void theShippedSettingsTrustNoProxy() throws Exception {
        MockEnvironment shipped = new MockEnvironment();   // the shipped settings alone, nothing from this machine
        for (PropertySource<?> source : new YamlPropertySourceLoader()
                .load("application", new ClassPathResource("application.yml"))) {
            shipped.getPropertySources().addLast(source);
        }
        String trusted = shipped.getProperty("ws.gateway.trusted-proxies");

        assertThat(trusted).isEmpty();
        assertThat(new ClientAddress(trusted).of(from("127.0.0.1", "203.0.113.9"))).isEqualTo("127.0.0.1");
    }

    @ParameterizedTest
    @ValueSource(strings = {"127.0.0.1", "::1", "0:0:0:0:0:0:0:1", "0000:0000:0000:0000:0000:0000:0000:0001",
            "::ffff:127.0.0.1", "::FFFF:127.0.0.1", "[::1]:8080", "127.0.0.1:443"})
    @DisplayName("every way of writing this machine's address is read as this machine")
    void thisMachineInAnySpelling(String written) {
        assertThat(ClientAddress.isThisMachine(written)).isTrue();
    }

    @ParameterizedTest
    @ValueSource(strings = {"127.0.0.6", "127.0.0.2", "127.1.2.3", "10.0.0.1", "::ffff:10.0.0.1", "203.0.113.9",
            "2001:db8::1", "::127.0.0.1", "unknown", "_hidden", "localhost", "fe80::1%eth0", "", "  "})
    @DisplayName("any other address, another 127.x one included (Istio's sidecar connects from 127.0.0.6), or anything "
            + "that isn't an address, isn't this machine")
    void notThisMachine(String written) {
        assertThat(ClientAddress.isThisMachine(written)).isFalse();
        assertThat(ClientAddress.isThisMachine(null)).isFalse();
    }

    private static MockHttpServletRequest withHeader(String peer, String name, String value) {
        MockHttpServletRequest request = new MockHttpServletRequest("PUT", "/api/admin/auth-config");
        request.setRemoteAddr(peer);
        if (name != null) {
            request.addHeader(name, value);
        }
        return request;
    }

    @Test
    @DisplayName("from this machine, naming no other: the connection is local and every forwarded address is too")
    void fromThisMachineOnly() {
        assertThat(ClientAddress.fromThisMachineOnly(withHeader("127.0.0.1", null, null))).isTrue();
        assertThat(ClientAddress.fromThisMachineOnly(withHeader("::1", "X-Forwarded-For", "127.0.0.1"))).isTrue();
        assertThat(ClientAddress.fromThisMachineOnly(withHeader("127.0.0.1", "X-Forwarded-For", "::ffff:127.0.0.1")))
                .isTrue();
        assertThat(ClientAddress.fromThisMachineOnly(withHeader("127.0.0.1", "Forwarded",
                "for=\"[::1]:4711\";proto=http"))).isTrue();
    }

    @ParameterizedTest
    @CsvSource(delimiter = '|', value = {
            "X-Forwarded-For|203.0.113.9",
            "X-Forwarded-For|127.0.0.1, 203.0.113.9",
            "X-Forwarded-For|unknown",
            "X-Forwarded-For|', 127.0.0.1'",
            "X-Forwarded-For|'127.0.0.1,'",
            "X-Forwarded-For|','",
            "x-real-ip|203.0.113.9",
            "Forwarded|for=203.0.113.9;proto=https",
            "Forwarded|for=127.0.0.1, for=\"[2001:db8::1]:4711\"",
            "Forwarded|for=_hidden",
            "True-Client-IP|203.0.113.9",
            "CF-Connecting-IP|203.0.113.9"})
    @DisplayName("a proxy on this machine passing on a caller from elsewhere, in any forwarding header, isn't from "
            + "this machine only")
    void aCallerFromElsewhereIsNamed(String header, String value) {
        assertThat(ClientAddress.fromThisMachineOnly(withHeader("127.0.0.1", header, value))).isFalse();
    }

    @Test
    @DisplayName("a connection from elsewhere isn't from this machine, whatever it writes")
    void aConnectionFromElsewhere() {
        assertThat(ClientAddress.fromThisMachineOnly(withHeader("10.1.2.3", "X-Forwarded-For", "127.0.0.1"))).isFalse();
        assertThat(ClientAddress.fromThisMachineOnly(withHeader("10.1.2.3", null, null))).isFalse();
        // a sidecar proxy in the same pod (Istio's connects from 127.0.0.6) passes on every caller from there
        assertThat(ClientAddress.fromThisMachineOnly(withHeader("127.0.0.6", null, null))).isFalse();
        assertThat(ClientAddress.fromThisMachineOnly(null)).isFalse();
    }
}
