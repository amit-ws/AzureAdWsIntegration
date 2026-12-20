package com.ws.wsAgenticSecurityGateway.intent.service;

import com.ws.wsAgenticSecurityGateway.intent.model.HoldCard;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldKind;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldStatus;
import com.ws.wsAgenticSecurityGateway.intent.model.StoredHold;
import com.ws.wsAgenticSecurityGateway.intent.wording.FinanceWording;
import com.ws.wsAgenticSecurityGateway.intent.wording.Wording;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * What an approval did, or where it stands, in one label every screen shows (build order step 53): the request box,
 * My requests and the approvals page read the gateway's label, so an action and a "continue?" question read the same
 * everywhere, with the door's own word for a request's steps.
 */
class ApprovalLabelsTest {

    private static final Instant NOW = Instant.parse("2026-12-20T10:00:00Z");

    private static ApprovalService.Owned owned(HoldKind kind, HoldStatus status, String statusReason) {
        StoredHold h = new StoredHold(UUID.randomUUID(), kind, kind == HoldKind.BUDGET ? HoldCard.BUDGET
                : HoldCard.POLICY, status, UUID.randomUUID(), "mac", "broker_place_order", "tenant.test",
                NOW.plusSeconds(600), null, statusReason);
        return new ApprovalService.Owned(null, h, null);
    }

    private static String label(HoldKind kind, HoldStatus status, Wording words) {
        return ApprovalService.label(owned(kind, status, null), NOW, words);
    }

    @Test
    @DisplayName("an action's label by where it stands")
    void actions() {
        Wording w = Wording.NEUTRAL;
        assertThat(label(HoldKind.CALL, HoldStatus.PENDING, w)).isEqualTo("Waiting for you");
        assertThat(label(HoldKind.CALL, HoldStatus.EXECUTING, w)).isEqualTo("Running");
        assertThat(label(HoldKind.CALL, HoldStatus.DONE, w)).isEqualTo("Approved");
        assertThat(label(HoldKind.CALL, HoldStatus.FAILED, w)).isEqualTo("Approved, but it didn't go through");
        assertThat(label(HoldKind.CALL, HoldStatus.OUTCOME_UNKNOWN, w)).isEqualTo("Approved; whether it ran is unknown");
        assertThat(label(HoldKind.CALL, HoldStatus.REJECTED, w)).isEqualTo("Declined");
        assertThat(label(HoldKind.CALL, HoldStatus.EXPIRED, w)).isEqualTo("Expired");
        assertThat(label(HoldKind.CALL, HoldStatus.CANCELLED, w)).isEqualTo("Withdrawn");
    }

    @Test
    @DisplayName("a \"continue?\" question's label names the waiting step in the door's own word")
    void continueQuestions() {
        assertThat(label(HoldKind.BUDGET, HoldStatus.DONE, Wording.NEUTRAL)).isEqualTo("Continued");
        assertThat(label(HoldKind.BUDGET, HoldStatus.FAILED, Wording.NEUTRAL))
                .isEqualTo("Continued, but the step didn't go through");
        assertThat(label(HoldKind.BUDGET, HoldStatus.OUTCOME_UNKNOWN, Wording.NEUTRAL))
                .isEqualTo("Continued; whether the step ran is unknown");
        assertThat(label(HoldKind.BUDGET, HoldStatus.FAILED, FinanceWording.get()))
                .isEqualTo("Continued, but the lookup didn't go through");
        assertThat(label(HoldKind.BUDGET, HoldStatus.OUTCOME_UNKNOWN, FinanceWording.get()))
                .isEqualTo("Continued; whether the lookup ran is unknown");
        assertThat(label(HoldKind.BUDGET, HoldStatus.CANCELLED, Wording.NEUTRAL)).isEqualTo("Stopped");
    }

    @Test
    @DisplayName("a card past its time reads as expired, even before the gateway marks it")
    void pastItsTime() {
        StoredHold h = new StoredHold(UUID.randomUUID(), HoldKind.CALL, HoldCard.POLICY, HoldStatus.PENDING,
                UUID.randomUUID(), "mac", "broker_place_order", "tenant.test", NOW.minusSeconds(1), null, null);
        assertThat(ApprovalService.label(new ApprovalService.Owned(null, h, null), NOW, Wording.NEUTRAL))
                .isEqualTo("Expired");
    }

    @Test
    @DisplayName("a card withdrawn while checks were off, or by an administrator, says so")
    void withdrawn() {
        assertThat(ApprovalService.label(owned(HoldKind.BUDGET, HoldStatus.CANCELLED,
                StoredHold.WITHDRAWN_INTENT_OFF), NOW, Wording.NEUTRAL)).isEqualTo("Withdrawn");
        assertThat(ApprovalService.label(owned(HoldKind.CALL, HoldStatus.CANCELLED,
                StoredHold.WITHDRAWN_BY_ADMIN), NOW, Wording.NEUTRAL)).isEqualTo("Withdrawn by an administrator");
    }
}
