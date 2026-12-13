package com.ws.wsAgenticSecurityGateway.intent.setup;

import com.ws.wsAgenticSecurityGateway.capabilityRegistry.pin.DeclaredCapability;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.pin.PinFormat;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.pin.Projection;
import com.ws.wsAgenticSecurityGateway.protocol.a2a.capability.pin.A2aDefinitions;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class OfflinePinsTest {

    private static final Path DIR = Path.of("src/test/resources/capability/pin");

    private static String raw(String file) throws Exception {
        return Files.readString(DIR.resolve(file), StandardCharsets.UTF_8);
    }

    @Test
    void savedToolListGivesTheOwnersTools() throws Exception {
        Projection p = OfflinePins.pinsOf("broker", raw("broker-tools.json"));
        assertThat(p.items()).extracting(DeclaredCapability::publishedName)
                .containsExactly("broker_place_order", "broker_send_report", "broker_news_sentiment", "broker_market_data");
        assertThat(p.items()).allSatisfy(c -> assertThat(c.format()).isEqualTo(PinFormat.MCP_TOOL));
    }

    @Test
    void aWholeReplyReadsLikeItsResult() throws Exception {
        String reply = "{\"jsonrpc\":\"2.0\",\"id\":2,\"result\":" + raw("broker-tools.json") + "}";
        assertThat(OfflinePins.pinsOf("broker", reply).items()).extracting(DeclaredCapability::pin)
                .containsExactlyElementsOf(OfflinePins.pinsOf("broker", raw("broker-tools.json")).items().stream()
                        .map(DeclaredCapability::pin).toList());
    }

    @Test
    void savedCardGivesItsCardAndSkills() throws Exception {
        Projection p = OfflinePins.pinsOf("advisor", raw("card-advisor.json"));
        assertThat(p.items()).extracting(DeclaredCapability::upstreamKey).containsExactly("card", "analyze");
        assertThat(p.items().get(1).publishedName()).isEqualTo("advisor.analyze");
    }

    @Test
    void theOwnerShapesOnlyPublishedNames() throws Exception {
        assertThat(OfflinePins.pinsOf("one", raw("broker-tools.json")).items().get(0).pin())
                .isEqualTo(OfflinePins.pinsOf("two", raw("broker-tools.json")).items().get(0).pin());
    }

    @Test
    void unreadableInputSaysSoPlainly() throws Exception {
        assertThatThrownBy(() -> OfflinePins.pinsOf("o", "{not json")).isInstanceOf(IllegalArgumentException.class)
                .hasMessage("The saved declaration couldn't be read.");
        assertThatThrownBy(() -> OfflinePins.pinsOf("o", "{\"tools\":[{\"name\":\"t\",\"inputSchema\":{\"additionalProperties\":{\"x\":1}}}]}"))
                .isInstanceOf(IllegalArgumentException.class).hasMessage("The saved tool list couldn't be read.");
        assertThatThrownBy(() -> OfflinePins.pinsOf("o", raw("card-duplicate-names.txt")))
                .isInstanceOf(A2aDefinitions.NamesRepeated.class);
    }
}
