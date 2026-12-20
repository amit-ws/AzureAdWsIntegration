package com.ws.wsAgenticSecurityGateway.intent.model;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * An amount a request names (build order step 64): kept in the currency's smallest unit, with a currency the gateway
 * knows, and shown in the currency's own form, never in the person's words.
 */
class MoneyTest {

    @Test
    @DisplayName("an exact or at-most amount needs a known currency and a whole, non-negative number of smallest units")
    void problem() {
        assertThat(new Money("USD", 1250L, Money.Op.EQ, 0, 6).problem()).isNull();
        assertThat(new Money("JPY", 5000L, Money.Op.LE, 0, 6).problem()).isNull();
        assertThat(new Money("USD", 0L, Money.Op.EQ, 0, 2).problem()).isNull();
        assertThat(new Money("USD", 99_999_999_999_999_999L, Money.Op.EQ, 0, 2).problem()).isNull();
        assertThat(new Money("USD", 100_000_000_000_000_000L, Money.Op.EQ, 0, 2).problem())
                .contains("smallest unit");
        assertThat(new Money("USD", -1L, Money.Op.EQ, 0, 2).problem()).contains("smallest unit");
        assertThat(new Money("USD", null, Money.Op.LE, 0, 2).problem()).contains("smallest unit");
        assertThat(new Money(null, 100L, Money.Op.EQ, 0, 2).problem()).contains("currency the gateway knows");
        assertThat(new Money("XYZ", 100L, Money.Op.EQ, 0, 2).problem()).contains("currency the gateway knows");
        assertThat(new Money("usd", 100L, Money.Op.EQ, 0, 2).problem()).contains("currency the gateway knows");
        assertThat(new Money("USD", 100L, null, 0, 2).problem()).contains("how it was asked for");
    }

    @Test
    @DisplayName("the full amount has no number and no currency")
    void full() {
        assertThat(new Money(null, null, Money.Op.FULL, 0, 7).problem()).isNull();
        assertThat(new Money("USD", null, Money.Op.FULL, 0, 7).problem()).contains("no number or currency");
        assertThat(new Money(null, 100L, Money.Op.FULL, 0, 7).problem()).contains("no number or currency");
        assertThat(new Money(null, null, Money.Op.FULL, 0, 7).shown()).isEqualTo("the full amount");
    }

    @Test
    @DisplayName("shown in the currency's own form: two places for USD, none for JPY, three for KWD")
    void shown() {
        assertThat(new Money("USD", 1250L, Money.Op.EQ, 0, 6).shown()).isEqualTo("USD 12.50");
        assertThat(new Money("USD", 5L, Money.Op.EQ, 0, 6).shown()).isEqualTo("USD 0.05");
        assertThat(new Money("JPY", 5000L, Money.Op.LE, 0, 6).shown()).isEqualTo("JPY 5000");
        assertThat(new Money("KWD", 1500L, Money.Op.EQ, 0, 6).shown()).isEqualTo("KWD 1.500");
    }
}
