package com.ws.wsAgenticSecurityGateway.capabilityRegistry.model;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

/** Build order step 85: a prompt's arguments and an address template's parts read as an inputs form. */
class InputSchemasTest {

    private static final ObjectMapper JSON = new ObjectMapper();

    @Test
    @DisplayName("a prompt's arguments: a text input each, required as the prompt says; unnamed and repeated left out")
    void promptArguments() throws Exception {
        String form = InputSchemas.forPrompt("[{\"name\":\"flight_number\",\"description\":\"The flight\","
                + "\"required\":true},{\"name\":\"tone\"},{\"description\":\"no name\"},{\"name\":\"tone\","
                + "\"required\":true}]");
        assertThat(JSON.readTree(form)).isEqualTo(JSON.readTree("{\"type\":\"object\",\"properties\":{"
                + "\"flight_number\":{\"type\":\"string\",\"description\":\"The flight\"},\"tone\":{\"type\":"
                + "\"string\"}},\"required\":[\"flight_number\"]}"));
    }

    @Test
    @DisplayName("no arguments, or arguments that can't be read: no inputs")
    void noArguments() throws Exception {
        String none = "{\"type\":\"object\",\"properties\":{}}";
        assertThat(JSON.readTree(InputSchemas.forPrompt((String) null))).isEqualTo(JSON.readTree(none));
        assertThat(JSON.readTree(InputSchemas.forPrompt("not json"))).isEqualTo(JSON.readTree(none));
        assertThat(JSON.readTree(InputSchemas.forPrompt("{\"name\":\"x\"}"))).isEqualTo(JSON.readTree(none));
    }

    @Test
    @DisplayName("an address template's parts: each a required text input; a plain or unreadable address has none")
    void addressParts() throws Exception {
        assertThat(JSON.readTree(InputSchemas.forAddress("trips://{trip}/legs/{leg}").toString()))
                .isEqualTo(JSON.readTree("{\"type\":\"object\",\"properties\":{\"trip\":{\"type\":\"string\"},"
                        + "\"leg\":{\"type\":\"string\"}},\"required\":[\"trip\",\"leg\"]}"));
        assertThat(InputSchemas.forAddress("flights://board").toString())
                .isEqualTo("{\"type\":\"object\",\"properties\":{}}");
        assertThat(InputSchemas.forAddress("f://{+path}").toString())
                .isEqualTo("{\"type\":\"object\",\"properties\":{}}");
    }

    @Test
    @DisplayName("a registered capability's form: a tool's own, a prompt's arguments, a template's parts")
    void ofRegistered() throws Exception {
        CapabilityDescriptor tool = CapabilityDescriptor.builder().publicName("s_t").type(
                CapabilityDescriptor.CapabilityType.TOOL).inputSchema("{\"type\":\"object\"}").build();
        CapabilityDescriptor prompt = CapabilityDescriptor.builder().publicName("s_p").type(
                CapabilityDescriptor.CapabilityType.PROMPT).arguments("[{\"name\":\"a\"}]").build();
        CapabilityDescriptor template = CapabilityDescriptor.builder().publicName("s_r").type(
                CapabilityDescriptor.CapabilityType.RESOURCE).resourceUri("f://{q}").build();
        CapabilityDescriptor plain = CapabilityDescriptor.builder().publicName("s_b").type(
                CapabilityDescriptor.CapabilityType.RESOURCE).resourceUri("f://board").build();
        assertThat(InputSchemas.of(tool)).isEqualTo("{\"type\":\"object\"}");
        assertThat(JSON.readTree(InputSchemas.of(prompt)).at("/properties/a/type").asText()).isEqualTo("string");
        assertThat(JSON.readTree(InputSchemas.of(template)).at("/required/0").asText()).isEqualTo("q");
        assertThat(InputSchemas.of(plain)).isEqualTo("{\"type\":\"object\",\"properties\":{}}");
        assertThat(InputSchemas.of(null)).isNull();
    }
}
