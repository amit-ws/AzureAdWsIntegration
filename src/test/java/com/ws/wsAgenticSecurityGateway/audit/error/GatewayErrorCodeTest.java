package com.ws.wsAgenticSecurityGateway.audit.error;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.regex.Pattern;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Every code the gateway answers with has a short label in plain words, for the Audit page to name and filter a refusal
 * by its real reason (Step 51). Labels are for the people who read the records, so they never use the gateway's
 * internal words.
 */
class GatewayErrorCodeTest {

    /** Words of the gateway's own build that no record reader should meet. */
    private static final Pattern INTERNAL = Pattern.compile("\\b(PDP|NHI|OBO|STS|jti|cnf|MCP|registry|capability)\\b",
            Pattern.CASE_INSENSITIVE);

    @Test
    @DisplayName("each code has its own code number and its own plain label")
    void eachCodeHasItsOwnLabel() {
        GatewayErrorCode[] codes = GatewayErrorCode.values();
        assertThat(Arrays.stream(codes).map(GatewayErrorCode::getCode).distinct()).hasSize(codes.length);
        assertThat(Arrays.stream(codes).map(GatewayErrorCode::getLabel).distinct()).hasSize(codes.length);
        for (GatewayErrorCode code : codes) {
            assertThat(code.getLabel()).as(code.name()).isNotBlank().hasSizeLessThanOrEqualTo(60)
                    .doesNotContain("_").doesNotContainPattern(INTERNAL);
            assertThat(code.getMessage()).as(code.name()).isNotBlank();
        }
    }

    @Test
    @DisplayName("the refusals that had all been recorded as a blocked agent each say what happened")
    void theRefusalsSayWhatHappened() {
        assertThat(GatewayErrorCode.TOKEN_REVOKED.getLabel()).isEqualTo("Revoked pass");
        assertThat(GatewayErrorCode.SENDER_CONSTRAINT_VIOLATION.getLabel()).isEqualTo("Pass bound to another agent");
        assertThat(GatewayErrorCode.HUMAN_PENDING_APPROVAL.getLabel()).isEqualTo("Person waiting for approval");
        assertThat(GatewayErrorCode.NHI_PENDING_APPROVAL.getLabel()).isEqualTo("Service identity waiting for approval");
        assertThat(GatewayErrorCode.AGENT_DEPROVISIONED.getLabel()).isEqualTo("Agent removed");
        assertThat(GatewayErrorCode.AGENT_BLOCKED.getLabel()).isEqualTo("Agent blocked");
    }

    @Test
    @DisplayName("a code number finds its code; an unknown number finds none")
    void byCode() {
        for (GatewayErrorCode code : GatewayErrorCode.values()) {
            assertThat(GatewayErrorCode.byCode(code.getCode())).isSameAs(code);
        }
        assertThat(GatewayErrorCode.byCode(-1)).isNull();
        assertThat(GatewayErrorCode.byCode(0)).isNull();
    }

    @Test
    @DisplayName("a record read back carries its code's label for the Audit page, never stored and never sent back in")
    void aRecordCarriesItsLabel() throws Exception {
        com.ws.wsAgenticSecurityGateway.audit.entity.GatewayAuditLog revoked =
                com.ws.wsAgenticSecurityGateway.audit.entity.GatewayAuditLog.builder()
                        .errorCode(GatewayErrorCode.TOKEN_REVOKED.getCode()).build();
        assertThat(revoked.getErrorLabel()).isEqualTo("Revoked pass");
        assertThat(com.ws.wsAgenticSecurityGateway.audit.entity.GatewayAuditLog.builder().build().getErrorLabel())
                .isNull();
        assertThat(com.ws.wsAgenticSecurityGateway.audit.entity.GatewayAuditLog.builder().errorCode(-1).build()
                .getErrorLabel()).isNull();

        com.fasterxml.jackson.databind.ObjectMapper json = new com.fasterxml.jackson.databind.ObjectMapper()
                .findAndRegisterModules();
        com.fasterxml.jackson.databind.JsonNode written = json.valueToTree(revoked);
        assertThat(written.path("errorLabel").asText()).isEqualTo("Revoked pass");
        assertThat(written.path("errorCode").asInt()).isEqualTo(-33015);

        com.ws.wsAgenticSecurityGateway.audit.entity.GatewayAuditLog readBack = json.readValue(
                "{\"errorCode\":-33016,\"errorLabel\":\"anything\"}",
                com.ws.wsAgenticSecurityGateway.audit.entity.GatewayAuditLog.class);
        assertThat(readBack.getErrorLabel()).as("worked out from the code, not taken in")
                .isEqualTo("Pass bound to another agent");
        assertThat(com.ws.wsAgenticSecurityGateway.audit.entity.GatewayAuditLog.class
                .getMethod("getErrorLabel").isAnnotationPresent(jakarta.persistence.Transient.class))
                .as("never a stored column").isTrue();
    }
}
