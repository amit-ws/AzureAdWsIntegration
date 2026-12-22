package com.ws.wsAgenticSecurityGateway.protocol.mcp.inbound;

import com.ws.wsAgenticSecurityGateway.capabilityRegistry.model.CapabilityDescriptor;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.model.UriTemplates;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/** Build order step 85: which published resource an address is for, the same on every door. */
class ResourceAddressesTest {

    private static CapabilityDescriptor resource(String publicName, String uri) {
        return CapabilityDescriptor.builder().publicName(publicName).serverConfigName("flights")
                .originalName(publicName).type(CapabilityDescriptor.CapabilityType.RESOURCE).resourceUri(uri).build();
    }

    private static final List<CapabilityDescriptor> PUBLISHED = List.of(
            resource("flights_board", "flights://board"),
            resource("flights_status", "flights://{flight_number}/status"),
            resource("flights_crew", "crew://{flight_number}"));

    @Test
    @DisplayName("a plain resource at exactly this address is read as itself, before any template")
    void plainFirst() {
        List<CapabilityDescriptor> withCatchAll = List.of(resource("flights_any", "flights://{what}"),
                resource("flights_board", "flights://board"));
        assertThat(ResourceAddresses.resolve("flights://board", withCatchAll))
                .isEqualTo(new ResourceAddresses.Resolution("flights_board", null));
    }

    @Test
    @DisplayName("an address that fits one template is read through it")
    void oneTemplate() {
        assertThat(ResourceAddresses.resolve("flights://AI202/status", PUBLISHED))
                .isEqualTo(new ResourceAddresses.Resolution("flights_status", null));
        assertThat(ResourceAddresses.resolve("crew://AI202", PUBLISHED))
                .isEqualTo(new ResourceAddresses.Resolution("flights_crew", null));
    }

    @Test
    @DisplayName("an address that fits nothing published is not found, as before")
    void nothing() {
        assertThat(ResourceAddresses.resolve("flights://AI202/gate", PUBLISHED))
                .isEqualTo(new ResourceAddresses.Resolution(null, null));
        assertThat(ResourceAddresses.resolve(null, PUBLISHED)).isEqualTo(new ResourceAddresses.Resolution(null, null));
        assertThat(ResourceAddresses.resolve("flights://board", null))
                .isEqualTo(new ResourceAddresses.Resolution(null, null));
    }

    @Test
    @DisplayName("an address that fits two templates is not read: the gateway can't tell which one it is for")
    void several() {
        List<CapabilityDescriptor> two = List.of(resource("a_status", "f://{x}/status"),
                resource("b_status", "f://{y}/status"));
        assertThat(ResourceAddresses.resolve("f://AI202/status", two))
                .isEqualTo(new ResourceAddresses.Resolution(null, UriTemplates.FITS_SEVERAL));
    }

    @Test
    @DisplayName("an address whose parts can't be read is not read, and is never sent on as not found")
    void unreadable() {
        List<CapabilityDescriptor> op = List.of(resource("f_path", "f://{+path}"));
        assertThat(ResourceAddresses.resolve("f://docs", op))
                .isEqualTo(new ResourceAddresses.Resolution(null, UriTemplates.UNREADABLE));
        // A part that isn't UTF-8, or holds a control character, fits only the loose way.
        assertThat(ResourceAddresses.resolve("flights://AI%FF/status", PUBLISHED))
                .isEqualTo(new ResourceAddresses.Resolution(null, UriTemplates.UNREADABLE));
        assertThat(ResourceAddresses.resolve("flights://AI%00/status", PUBLISHED))
                .isEqualTo(new ResourceAddresses.Resolution(null, UriTemplates.UNREADABLE));
        // The template itself is not an address.
        assertThat(ResourceAddresses.resolve("flights://{flight_number}/status", PUBLISHED))
                .isEqualTo(new ResourceAddresses.Resolution(null, UriTemplates.UNREADABLE));
    }

    @Test
    @DisplayName("one readable fit and one unreadable fit: not read, as either could be the one meant")
    void readableAndUnreadable() {
        List<CapabilityDescriptor> mixed = List.of(resource("f_q", "f://{q}"), resource("f_path", "f://{+path}"));
        assertThat(ResourceAddresses.resolve("f://docs", mixed))
                .isEqualTo(new ResourceAddresses.Resolution(null, UriTemplates.FITS_SEVERAL));
    }
}
