package com.ws.wsAgenticSecurityGateway.pdp.dto;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Build order step 41: a decision's plain notice is written only when there is one, so every decision written before
 * (and every one without a notice) reads exactly as it did; a copy made to add the notice keeps everything else.
 */
class PolicyEvaluationResultNoticeTest {

    private static final ObjectMapper JSON = new ObjectMapper();

    private static PolicyEvaluationResult deny() {
        return PolicyEvaluationResult.builder().decision("DENY").matchedPolicies(Set.of("intent-unlabelled"))
                .reason("Denied by task rules [intent-unlabelled]").evaluationDurationMs(3).decisionBasis(null).build();
    }

    @Test
    @DisplayName("no notice: the key is never written")
    void noNoticeNoKey() throws Exception {
        JsonNode written = JSON.valueToTree(deny());
        assertThat(written.has("notice")).isFalse();
        assertThat(written.get("decision").asText()).isEqualTo("DENY");
    }

    @Test
    @DisplayName("a notice is written, and the copy keeps every other part of the decision")
    void noticeWritten() throws Exception {
        PolicyEvaluationResult before = deny();
        PolicyEvaluationResult with = before.toBuilder().notice(PolicyEvaluationResult.NOTICE_TOOL_CHANGED).build();
        JsonNode written = JSON.valueToTree(with);
        assertThat(written.get("notice").asText()).isEqualTo("TOOL_CHANGED");
        assertThat(with.getDecision()).isEqualTo(before.getDecision());
        assertThat(with.getMatchedPolicies()).isEqualTo(before.getMatchedPolicies());
        assertThat(with.getReason()).isEqualTo(before.getReason());
        assertThat(with.getEvaluationDurationMs()).isEqualTo(before.getEvaluationDurationMs());
        assertThat(before.getNotice()).as("the decision it was copied from is unchanged").isNull();
        assertThat(JSON.valueToTree(before).has("notice")).isFalse();
    }
}
