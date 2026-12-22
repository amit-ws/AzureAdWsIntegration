package com.ws.wsAgenticSecurityGateway.capabilityRegistry.model;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;

/** Build order step 85: address templates as the gateway reads them (RFC 6570 simple expressions). */
class UriTemplatesTest {

    private static Optional<Map<String, String>> read(String template, String address) {
        return UriTemplates.parse(template).flatMap(t -> t.match(address));
    }

    @Test
    @DisplayName("a template has a brace; a plain address has none")
    void templateOrPlain() {
        assertThat(UriTemplates.isTemplate("flights://{flight_number}/status")).isTrue();
        assertThat(UriTemplates.isTemplate("flights://board")).isFalse();
        assertThat(UriTemplates.isTemplate("odd}")).isTrue();
        assertThat(UriTemplates.isTemplate(null)).isFalse();
        assertThat(UriTemplates.parse("flights://board")).isEmpty();
        assertThat(UriTemplates.variables("flights://board")).isEmpty();
    }

    @Test
    @DisplayName("each simple expression gives its part of the address, in the template's order")
    void readsEachPart() {
        assertThat(UriTemplates.variables("trips://{trip.id}/legs/{leg}")).containsExactly("trip.id", "leg");
        Map<String, String> values = read("trips://{trip.id}/legs/{leg}", "trips://T-9/legs/2").orElseThrow();
        assertThat(values).containsExactly(Map.entry("trip.id", "T-9"), Map.entry("leg", "2"));
        assertThat(read("flights://{flight_number}/status", "flights://AI202/status"))
                .contains(Map.of("flight_number", "AI202"));
    }

    @Test
    @DisplayName("a part is percent-decoded as UTF-8; one that isn't UTF-8 or holds a control character isn't read")
    void decodesStrictly() {
        assertThat(read("f://{q}", "f://AI%20202")).contains(Map.of("q", "AI 202"));
        assertThat(read("f://{q}", "f://Z%C3%BCrich")).contains(Map.of("q", "Zürich"));
        assertThat(read("f://{q}", "f://%FF")).isEmpty();
        assertThat(read("f://{q}", "f://a%00b")).isEmpty();
        assertThat(read("f://{q}", "f://a%0Ab")).isEmpty();
    }

    @Test
    @DisplayName("a part is unreserved characters or escapes, never a slash, a raw space, a brace or nothing")
    void partsAreStrict() {
        assertThat(read("f://{q}/status", "f://a/b/status")).isEmpty();
        assertThat(read("f://{q}", "f://a b")).isEmpty();
        assertThat(read("f://{q}", "f://{q}")).isEmpty();
        assertThat(read("f://{q}/status", "f:///status")).isEmpty();
        assertThat(read("f://{q}", "f://a?b=1")).isEmpty();
        assertThat(read("f://{q}", "g://a")).isEmpty();
        assertThat(read("f://x.{q}", "f://xy.a")).isEmpty(); // literal text is literal: the dot isn't "any character"
    }

    @Test
    @DisplayName("an operator, a list, a modifier, a name used twice or an unbalanced brace: the template isn't read")
    void otherFormsAreNotRead() {
        for (String t : List.of("f://{+path}", "f://x{?q}", "f://{a,b}", "f://{q:3}", "f://{q*}", "f://{q}/{q}",
                "f://{q", "f://q}", "f://}{q}", "f://{}", "f://{a-b}", "f://{.q}")) {
            assertThat(UriTemplates.parse(t)).as(t).isEmpty();
            assertThat(UriTemplates.variables(t)).as(t).isEmpty();
        }
    }

    @Test
    @DisplayName("too long to read: no template, and no address matched through one")
    void tooLong() {
        String longTemplate = "f://" + "a".repeat(UriTemplates.MAX_LENGTH) + "/{q}";
        assertThat(UriTemplates.parse(longTemplate)).isEmpty();
        assertThat(read("f://{q}", "f://" + "a".repeat(UriTemplates.MAX_LENGTH * 4))).isEmpty();
    }

    @Test
    @DisplayName("the loose fit is the MCP library's: each expression one or more characters other than a slash")
    void looseFit() {
        assertThat(UriTemplates.looseFit("f://{+path}", "f://a")).isTrue();
        assertThat(UriTemplates.looseFit("f://{+path}", "f://a/b")).isFalse();
        assertThat(UriTemplates.looseFit("f://{q}", "f://a%FF")).isTrue();
        assertThat(UriTemplates.looseFit("f://{q}", "g://a")).isFalse();
        assertThat(UriTemplates.looseFit(null, "f://a")).isFalse();
    }

    @Test
    @DisplayName("the values read are kept as read: they can't be changed afterwards")
    void valuesCantChange() {
        Map<String, String> values = read("f://{q}", "f://a").orElseThrow();
        org.assertj.core.api.Assertions.assertThatThrownBy(() -> values.put("q", "b"))
                .isInstanceOf(UnsupportedOperationException.class);
    }
}
