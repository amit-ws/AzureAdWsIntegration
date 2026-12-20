package com.ws.wsAgenticSecurityGateway.intent.pack;

import com.ws.wsAgenticSecurityGateway.capabilityRegistry.pin.Pins;
import com.ws.wsAgenticSecurityGateway.intent.setup.IntentCapabilityDefinitionRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Build order step 46: what a tool a config pack relies on declares, read by the gateway's own label drafter from the
 * definition the gateway kept for the version the pack names. A version that was never kept, or can't be read, is
 * unknown (the validator reads that the strictest way); reading never fails.
 */
class PackToolFactsTest {

    static final String REFUND = "{\"name\":\"refund_payment\",\"description\":\"Refunds a payment.\","
            + "\"inputSchema\":{\"type\":\"object\",\"properties\":{\"payment_id\":{\"type\":\"string\"},"
            + "\"amount\":{\"type\":\"number\"}},\"required\":[\"payment_id\",\"amount\"]}}";
    static final String QUOTE = "{\"name\":\"get_quote\",\"description\":\"Gets the latest price of a company.\","
            + "\"inputSchema\":{\"type\":\"object\",\"properties\":{\"symbol\":{\"type\":\"string\"}},"
            + "\"required\":[\"symbol\"]}}";
    static final PackFile.Need REFUND_NEED = new PackFile.Need("MCP", "payments", "refund_payment", "mcp.tool/1",
            "RefundPaymentVersionOne00000000000000000001");
    static final PackFile.Need QUOTE_NEED = new PackFile.Need("MCP", "market", "get_quote", "mcp.tool/1",
            "GetQuoteVersionOne000000000000000000000001");

    IntentCapabilityDefinitionRepository definitions;
    PackToolFacts facts;

    @BeforeEach
    void setUp() {
        definitions = mock(IntentCapabilityDefinitionRepository.class);
        facts = new PackToolFacts(definitions);
    }

    @Test
    @DisplayName("A tool that refunds money and takes an amount is read as both; a price lookup as neither")
    void readsWhatEachToolDeclares() {
        when(definitions.definitionsAt(eq("acme"), eq("MCP"), eq("payments"), eq("TOOL"),
                eq(Pins.s256("refund_payment")), eq(REFUND_NEED.pin()))).thenReturn(List.of(REFUND));
        when(definitions.definitionsAt(eq("acme"), eq("MCP"), eq("market"), eq("TOOL"),
                eq(Pins.s256("get_quote")), eq(QUOTE_NEED.pin()))).thenReturn(List.of(QUOTE));
        assertThat(facts.of("acme", REFUND_NEED)).isEqualTo(new PackToolFacts.Declared(true, true));
        assertThat(facts.of("acme", QUOTE_NEED)).isEqualTo(PackToolFacts.Declared.NO_MONEY);
    }

    @Test
    @DisplayName("A version's declaration never changes, so it is read once per tenant")
    void readOnce() {
        when(definitions.definitionsAt(anyString(), anyString(), anyString(), anyString(), anyString(), anyString()))
                .thenReturn(List.of(REFUND));
        facts.of("acme", REFUND_NEED);
        facts.of("acme", REFUND_NEED);
        verify(definitions, times(1)).definitionsAt(eq("acme"), any(), any(), any(), any(), any());
        facts.of("other", REFUND_NEED);
        verify(definitions, times(1)).definitionsAt(eq("other"), any(), any(), any(), any(), any());
    }

    @Test
    @DisplayName("A version never kept, or one that can't be read, is unknown and isn't looked up again at once")
    void unknown() {
        when(definitions.definitionsAt(anyString(), anyString(), anyString(), anyString(), anyString(), anyString()))
                .thenReturn(List.of());
        assertThat(facts.of("acme", REFUND_NEED)).isEqualTo(PackToolFacts.Declared.UNKNOWN);
        assertThat(facts.of("acme", REFUND_NEED)).isEqualTo(PackToolFacts.Declared.UNKNOWN);
        verify(definitions, times(1)).definitionsAt(any(), any(), any(), any(), any(), any());

        when(definitions.definitionsAt(eq("down"), any(), any(), any(), any(), any()))
                .thenThrow(new IllegalStateException("database down"));
        assertThat(facts.of("down", QUOTE_NEED)).isEqualTo(PackToolFacts.Declared.UNKNOWN);
        assertThat(facts.of("down", QUOTE_NEED)).isEqualTo(PackToolFacts.Declared.UNKNOWN);
        verify(definitions, times(1)).definitionsAt(eq("down"), any(), any(), any(), any(), any());

        assertThat(facts.of(null, QUOTE_NEED)).isEqualTo(PackToolFacts.Declared.UNKNOWN);
        assertThat(facts.of("acme", null)).isEqualTo(PackToolFacts.Declared.UNKNOWN);
    }
}
