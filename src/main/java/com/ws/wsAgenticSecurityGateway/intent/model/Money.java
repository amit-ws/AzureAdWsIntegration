package com.ws.wsAgenticSecurityGateway.intent.model;

import com.fasterxml.jackson.annotation.JsonIgnore;
import com.ws.wsAgenticSecurityGateway.intent.kind.ValueKind;

import java.util.Currency;

/**
 * An amount of money a request names (build order step 64), in the currency's smallest unit, with the place in the
 * person's words that names it. Amounts are kept as ceilings: a request moves at most what it names.
 *
 * @param currency the ISO 4217 code, or null for {@link Op#FULL}
 * @param minor    the amount in the currency's smallest unit (cents for USD, none for JPY), or null for {@link Op#FULL}
 * @param op       how the amount was asked for: exactly, at most, or the full amount
 * @param start    where the words naming it start (character offset, inclusive)
 * @param end      where they end (exclusive)
 */
public record Money(String currency, Long minor, Op op, int start, int end) {

    /** How an amount was asked for. */
    public enum Op {
        /** This amount ("EUR 40"). */
        EQ,
        /** At most this amount ("up to EUR 40"). */
        LE,
        /** The whole amount, whatever it is ("in full"): no number and no currency. */
        FULL
    }

    /** The most digits an amount in the smallest unit may have (fits a long with room to add). */
    public static final int MINOR_DIGITS_MOST = 17;

    /**
     * Why this amount can't be kept, as a plain sentence, or null when it can: an exact or at-most amount needs a
     * currency the gateway knows and a whole, non-negative number of smallest units; the full amount has neither.
     */
    @JsonIgnore
    public String problem() {
        if (op == null) {
            return "An amount must say how it was asked for";
        }
        if (op == Op.FULL) {
            return currency == null && minor == null ? null : "The full amount has no number or currency";
        }
        if (currency == null || !knownCurrency(currency)) {
            return "An amount needs a currency the gateway knows";
        }
        if (minor == null || minor < 0 || String.valueOf(minor).length() > MINOR_DIGITS_MOST) {
            return "An amount needs a whole, non-negative number of its currency's smallest unit";
        }
        return null;
    }

    /**
     * The amount as people read it, in the currency's own form ("USD 5000.00"), or "the full amount". Never the
     * person's words.
     */
    @JsonIgnore
    public String shown() {
        if (op == Op.FULL || currency == null || minor == null) {
            return "the full amount";
        }
        int digits = Currency.getInstance(currency).getDefaultFractionDigits();
        return currency + " " + new java.math.BigDecimal(java.math.BigInteger.valueOf(minor), Math.max(0, digits))
                .toPlainString();
    }

    /** Whether the gateway knows this ISO 4217 code and its smallest unit (the same test the config packs' kinds use). */
    public static boolean knownCurrency(String code) {
        return ValueKind.knownCurrency(code);
    }
}
