package com.ws.wsAgenticSecurityGateway.intent.model;

/**
 * How much a label's tool or skill can do, for the sign-in an approval card asks for (engine plan, "Sign-in when
 * answering a card"; used from M16). NONE for reads; LOW only for a change an admin marked low; MEDIUM for other
 * changes; HIGH for money, sends, deletes and permission or contact changes.
 */
public enum LabelRiskTier {
    NONE, LOW, MEDIUM, HIGH
}
