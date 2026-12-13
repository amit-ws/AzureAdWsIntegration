package com.ws.wsAgenticSecurityGateway.capabilityRegistry.pin;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class EndpointFingerprintTest {

    @Test
    void caseAndDefaultPortAndEmptyPath() {
        EndpointFingerprint plain = EndpointFingerprint.of("https://mcp.example.org/");
        assertThat(EndpointFingerprint.of("HTTPS://MCP.Example.org:443")).isEqualTo(plain);
        assertThat(plain.s256()).isEqualTo(Pins.s256("https://mcp.example.org:443/"));
        assertThat(plain.origin()).isEqualTo("https://mcp.example.org");
        assertThat(EndpointFingerprint.of("http://h").s256()).isEqualTo(Pins.s256("http://h:80/"));
    }

    @Test
    void queryFragmentAndUserPartDropped() {
        EndpointFingerprint withKey = EndpointFingerprint.of("https://user:secret@mcp.example.org/mcp?apikey=K123#top");
        assertThat(withKey).isEqualTo(EndpointFingerprint.of("https://mcp.example.org/mcp"));
        assertThat(withKey.origin()).doesNotContain("secret").doesNotContain("K123");
    }

    @Test
    void otherPortsAndPathsCount() {
        EndpointFingerprint p = EndpointFingerprint.of("http://127.0.0.1:11010/mcp/");
        assertThat(p.origin()).isEqualTo("http://127.0.0.1:11010");
        assertThat(p).isNotEqualTo(EndpointFingerprint.of("http://127.0.0.1:11011/mcp/"));
        assertThat(p).isNotEqualTo(EndpointFingerprint.of("http://127.0.0.1:11010/mcp"));
        assertThat(EndpointFingerprint.of("https://h/a%20b").s256()).isEqualTo(Pins.s256("https://h:443/a%20b"));
    }

    @Test
    void unreadableAddressNeverRepeated() {
        for (String bad : new String[]{"", "not a url with apikey=K9", "mailto:x@example.org", "/relative?apikey=K9"}) {
            assertThatThrownBy(() -> EndpointFingerprint.of(bad)).isInstanceOf(IllegalArgumentException.class)
                    .hasMessageNotContaining("K9").hasMessageNotContaining("example");
        }
    }
}
