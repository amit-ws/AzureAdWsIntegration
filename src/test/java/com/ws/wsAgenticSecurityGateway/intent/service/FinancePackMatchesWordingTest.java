package com.ws.wsAgenticSecurityGateway.intent.service;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldCard;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.core.io.ClassPathResource;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Build order step 45: the finance config pack's wording is word for word what people read today. The gateway keeps
 * its built-in wording until the engine plan renders it from the pack (M7), so the two must never drift apart.
 */
class FinancePackMatchesWordingTest {

    private static final ObjectMapper JSON = new ObjectMapper();
    private static final Path FACTS = Path.of(
            "src/main/java/com/ws/wsAgenticSecurityGateway/intent/service/IntentFactsService.java");

    static Map<String, JsonNode> wording() throws IOException {
        Map<String, JsonNode> out = new LinkedHashMap<>();
        try (InputStream in = new ClassPathResource("intent/packs/finance/pack.json").getInputStream()) {
            for (JsonNode i : JSON.readTree(in).path("items")) {
                if (i.path("section").asText().equals("WORDING")) {
                    out.put(i.path("key").asText(), i.path("body"));
                }
            }
        }
        return out;
    }

    @Test
    @DisplayName("Reasons people read: each is in the gateway's code as written, placeholders apart")
    void reasons() throws IOException {
        Map<String, JsonNode> w = wording();
        String code = Files.readString(FACTS, StandardCharsets.UTF_8).replaceAll("\"\\s*\\+\\s*\"", "");
        for (String key : new String[]{"not-in-request", "change-names-nothing", "direction-differs",
                "quantity-differs", "read-only-request", "change-to-confirm", "send-to-confirm", "recipient-not-named",
                "more-calls-needed"}) {
            String text = w.get(key).path("text").asText();
            for (String part : text.split("\\{[a-z]+}")) {
                assertThat(code).as(key).contains(part);
            }
        }
        assertThat(IntentFactsService.openLimitReason(3)).isEqualTo(w.get("open-room").path("text").asText()
                .replace("{limit}", "3"));
        assertThat(IntentFactsService.openLimitReason(1)).isEqualTo(w.get("open-room").path("textOne").asText());
    }

    @Test
    @DisplayName("Card titles people read: the same words as the approval cards")
    void cards() throws IOException {
        Map<String, JsonNode> w = wording();
        assertThat(ApprovalService.title(HoldCard.CHANGE_IN_RESEARCH))
                .isEqualTo(w.get("card-change-in-read").path("text").asText());
        assertThat(ApprovalService.title(HoldCard.CHANGE_NOT_CONFIRMED))
                .isEqualTo(w.get("card-change-to-confirm").path("text").asText());
        assertThat(ApprovalService.title(HoldCard.SEND)).isEqualTo(w.get("card-send-to-confirm").path("text").asText());
        assertThat(ApprovalService.title(HoldCard.BUDGET)).isEqualTo(w.get("card-more-calls").path("text").asText());
    }

    @Test
    @DisplayName("The names of the two kinds of request, as the request summary gives them to the console")
    void requestNames() throws IOException {
        Map<String, JsonNode> w = wording();
        String summary = Files.readString(Path.of(
                "src/main/java/com/ws/wsAgenticSecurityGateway/intent/service/TaskSummary.java"), StandardCharsets.UTF_8);
        assertThat(summary).contains("spec.mode() == TaskMode.WRITE ? \"" + w.get("request-change").path("text").asText()
                + "\" : \"" + w.get("request-read").path("text").asText() + "\"");
    }
}
