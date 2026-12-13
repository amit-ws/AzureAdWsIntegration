package com.ws.wsAgenticSecurityGateway.capabilityRegistry.pin;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.JsonNodeFactory;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class PinsTest {

    private static final JsonNodeFactory NODES = JsonNodeFactory.instance;

    @Test
    void s256IsUnpaddedBase64UrlSha256() {
        assertThat(Pins.s256("")).isEqualTo("47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU").hasSize(43);
        assertThat(Pins.s256("abc")).isEqualTo("ungWv48Bz-pBQUDeXa4iI7ADYaOWF3qctBD_YfIAFa0");
    }

    @Test
    void pinIsTheDigestOfDefinitionAndFormat() throws Exception {
        ObjectNode d = (ObjectNode) new ObjectMapper().readTree("{\"name\":\"t\",\"description\":\"é\"}");
        String expected = Pins.s256("{\"definition\":{\"description\":\"é\",\"name\":\"t\"},\"format\":\"mcp.tool/1\"}");
        assertThat(Pins.pin(PinFormat.MCP_TOOL, d)).isEqualTo(expected);
        assertThat(Pins.pin(PinFormat.MCP_PROMPT, d)).isNotEqualTo(expected);
    }

    @Test
    void declaredIsThePinUnlessSomethingIsRecorded() {
        ObjectNode d = NODES.objectNode().put("name", "s");
        assertThat(Pins.declared(PinFormat.MCP_SERVER, d, null)).isEqualTo(Pins.pin(PinFormat.MCP_SERVER, d));
        ObjectNode r = NODES.objectNode().put("version", "1");
        assertThat(Pins.declared(PinFormat.MCP_SERVER, d, r)).isEqualTo(Pins.s256(
                "{\"definition\":{\"name\":\"s\"},\"format\":\"mcp.server/1\",\"recorded\":{\"version\":\"1\"}}"));
    }

    @Test
    void theOneEmptyRule() {
        ObjectNode o = NODES.objectNode();
        Pins.member(o, "null", NODES.nullNode());
        Pins.member(o, "absent", null);
        Pins.member(o, "blank", NODES.textNode(""));
        Pins.member(o, "none", NODES.arrayNode());
        Pins.member(o, "object", NODES.objectNode());
        Pins.member(o, "false", NODES.booleanNode(false));
        Pins.member(o, "zero", NODES.numberNode(0));
        Pins.member(o, "space", NODES.textNode(" "));
        assertThat(Rfc8785.text(o)).isEqualTo("{\"false\":false,\"object\":{},\"space\":\" \",\"zero\":0}");
    }

    @Test
    void releasedTagsAreUnique() {
        assertThat(PinFormat.ofTag("mcp.resource-template/1")).isEqualTo(PinFormat.MCP_RESOURCE_TEMPLATE);
        assertThat(PinFormat.ofTag("mcp.tool/2")).isNull();
        assertThat(java.util.Arrays.stream(PinFormat.values()).map(PinFormat::tag).distinct()).hasSize(PinFormat.values().length);
    }
}
