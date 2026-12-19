package com.ws.wsAgenticSecurityGateway.intent.setup;

import com.ws.ThrowawayDatabaseTest;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.event.CapabilitySyncEvent;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.event.ListingOutcome;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.pin.DeclaredCapability;
import com.ws.wsAgenticSecurityGateway.intent.model.LabelStatus;
import com.ws.wsAgenticSecurityGateway.intent.model.StoredLabel;
import com.ws.wsAgenticSecurityGateway.intent.service.SetupDraftView;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.test.context.TestPropertySource;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.support.DefaultTransactionDefinition;
import org.springframework.transaction.support.TransactionTemplate;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.InstanceOfAssertFactories.LIST;
import static org.assertj.core.api.InstanceOfAssertFactories.MAP;

/**
 * A second admin for a loosening (build order step 38), on a real PostgreSQL: loosening the label of a tool that moves
 * money, sends or changes privileges waits for a second admin and changes nothing until one approves; the admin who
 * asked can't approve or decline it, only withdraw it; another admin's approval runs every check again and applies
 * exactly what was asked, naming both admins; a change whose draft or label in force moved goes stale, and one left
 * waiting expires after seven days; a decision under way holds the change, so two admins never both decide it; one
 * tenant never sees or decides another's.
 */
@ThrowawayDatabaseTest
@TestPropertySource(properties = {"ws.gateway.intent.setup.enabled=true", "ws.gateway.intent.background-jobs=true",
        "ws.gateway.intent.labels.dev-seed=true"})
class SecondAdminDbTest {

    private static final String REASON = "Checked the server's own documentation for this tool.";
    private static final String NOTE = "Checked with the payments owner.";

    /** One tool server: a refund (money), a role grant (privilege), a message (send) and a note update (none). */
    private static final String OPS = """
            {"tools": [
              {"name": "refund_payment", "description": "Refunds a payment.",
               "inputSchema": {"type": "object", "properties": {"payment_id": {"type": "string"},
                 "amount": {"type": "number"}}, "required": ["payment_id", "amount"]}},
              {"name": "grant_role", "description": "Grants a role.",
               "inputSchema": {"type": "object", "properties": {"user_id": {"type": "string"},
                 "role": {"type": "string"}}, "required": ["user_id", "role"]}},
              {"name": "send_message", "description": "Sends a message.",
               "inputSchema": {"type": "object", "properties": {"to": {"type": "string"},
                 "text": {"type": "string"}}, "required": ["to"]}},
              {"name": "update_note", "description": "Updates the note about the refund.",
               "inputSchema": {"type": "object", "properties": {"note_id": {"type": "string"},
                 "text": {"type": "string"}}, "required": ["note_id"]}}
            ]}
            """;

    private static final SetupReviewService.LabelInput REFUND_MEDIUM = new SetupReviewService.LabelInput("write",
            "payment_id", false, null, "amount", null, false, "medium", null);
    private static final SetupReviewService.LabelInput GRANT_MEDIUM = new SetupReviewService.LabelInput("write",
            "user_id", false, null, null, null, false, "medium", null);
    private static final SetupReviewService.LabelInput MESSAGE_AS_READ = new SetupReviewService.LabelInput("read",
            null, false, null, null, null, false, "none", null);
    private static final SetupReviewService.LabelInput NOTE_LOW = new SetupReviewService.LabelInput("write",
            "note_id", false, null, null, null, false, "low", null);
    // Stricter than the draft: its results may carry text someone else wrote.
    private static final SetupReviewService.LabelInput REFUND_OUTSIDE = new SetupReviewService.LabelInput("write",
            "payment_id", false, null, "amount", null, true, "high", null);

    @Autowired
    private SetupService setup;
    @Autowired
    private SetupReviewService reviews;
    @Autowired
    private SetupDraftView view;
    @Autowired
    private IntentLabelDraftRepository drafts;
    @Autowired
    private IntentPendingChangeRepository changes;
    @Autowired
    private LabelStore store;
    @Autowired
    private IntentLabelRepository labelRows;
    @Autowired
    private CapabilitySnapshotStore snapshotStore;
    @Autowired
    private PlatformTransactionManager transactions;

    private long sequence;

    @Test
    void loosensAMoneyToolOnlyWhenASecondAdminApprovesAndNamesBothAdmins() {
        String tenant = tenant();
        keep(tenant, "ops", OPS);
        setup.reconcile(tenant, null, null, Instant.now());
        IntentLabelDraftEntity d = draft(tenant, "refund_payment");
        assertThat(d.getFlags()).contains("MONEY");

        SetupReviewService.ApproveRequest asked = new SetupReviewService.ApproveRequest(REFUND_MEDIUM, null, REASON);
        SetupReviewService.Review checked = reviews.check(tenant, d.getId(), asked);
        assertThat(checked.body()).containsEntry("reasonNeeded", true).containsEntry("secondAdminNeeded", true)
                .containsEntry("secondAdminText", "This loosens the label of a tool that moves money, so a second "
                        + "admin must approve it. Until then nothing changes.");

        Instant at = Instant.now();
        SetupReviewService.Review waits = reviews.approve(tenant, d.getId(), asked, "gw-admin", "sub-1", at);
        assertThat(waits.status()).isEqualTo(SetupReviewService.Status.WAITING);
        assertThat(waits.message()).isEqualTo(checked.body().get("secondAdminText"));
        assertThat(waits.body()).extractingByKey("waiting").asInstanceOf(MAP)
                .containsEntry("requestedBy", "gw-admin").containsKey("id").containsKey("expiresAt");
        assertThat(store.all(tenant)).as("nothing applies while it waits").isEmpty();
        assertThat(drafts.findById(d.getId()).orElseThrow().getStatus()).isEqualTo(IntentLabelDraftEntity.OPEN);
        UUID changeId = UUID.fromString((String) ((Map<?, ?>) waits.body().get("waiting")).get("id"));
        IntentPendingChangeEntity c = changes.findById(changeId).orElseThrow();
        assertThat(c.getStatus()).isEqualTo(IntentPendingChangeEntity.WAITING);
        assertThat(c.getRequestedBySub()).isEqualTo("sub-1");
        assertThat(c.getReason()).isEqualTo(REASON);
        assertThat(Duration.between(c.getRequestedAt(), c.getExpiresAt())).isEqualTo(Duration.ofDays(7));

        // While it waits: no second change for the draft, from the same admin or another one.
        assertThat(reviews.approve(tenant, d.getId(), asked, "gw-admin", "sub-1", Instant.now()).message())
                .isEqualTo(String.format(SetupReviewService.ALREADY_WAITING, "gw-admin"));
        assertThat(reviews.approve(tenant, d.getId(), asked, "second-admin", "sub-2", Instant.now()).status())
                .isEqualTo(SetupReviewService.Status.CONFLICT);
        assertThat(reviews.check(tenant, d.getId(), asked).body()).extractingByKey("waiting").asInstanceOf(MAP)
                .containsEntry("id", changeId.toString());

        // The inbox shows who asked, why and what it loosens.
        List<Map<String, Object>> inbox = list(tenant, "waiting");
        assertThat(inbox).hasSize(1);
        assertThat(inbox.get(0)).containsEntry("id", changeId.toString()).containsEntry("status", "waiting")
                .containsEntry("requestedBy", "gw-admin").containsEntry("reason", REASON).containsEntry("mine", true);
        assertThat((List<?>) reviews.changes(tenant, "waiting", "sub-2", Instant.now()).body().get("changes"))
                .singleElement().asInstanceOf(MAP).containsEntry("mine", false);
        assertThat(view.draft(tenant, d.getId()).orElseThrow()).extractingByKey("waiting").asInstanceOf(MAP)
                .containsEntry("id", changeId.toString()).containsEntry("requestedBy", "gw-admin")
                .containsEntry("reason", REASON);
        assertThat(inbox.get(0)).extractingByKey("summary").asInstanceOf(MAP)
                .containsEntry("secondAdminNeeded", true).extractingByKey("tool").asInstanceOf(MAP)
                .containsEntry("key", "refund_payment").containsEntry("owner", "ops").containsEntry("protocol", "MCP");
        assertThat(inbox.get(0)).extractingByKey("summary").asInstanceOf(MAP).as("worded for the second admin")
                .containsEntry("looserText", ((String) checked.body().get("looserText"))
                        .replace("Your changes", "The changes asked for"));
        assertThat((String) checked.body().get("looserText")).startsWith("Your changes are looser than the draft on");
        assertThat(inbox.get(0)).extractingByKey("summary").asInstanceOf(MAP).extractingByKey("label")
                .asInstanceOf(MAP).as("what a second admin's approval applies")
                .containsEntry("effect", "write").containsEntry("riskTier", "medium")
                .extractingByKey("flags").asInstanceOf(org.assertj.core.api.InstanceOfAssertFactories.LIST)
                .contains("money");

        // The admin who asked can't approve or decline it.
        SetupReviewService.Review own = reviews.approveChange(tenant, changeId, null, "gw-admin", "sub-1",
                Instant.now());
        assertThat(own.status()).isEqualTo(SetupReviewService.Status.FORBIDDEN);
        assertThat(own.message()).isEqualTo(SetupReviewService.OWN_CHANGE);
        SetupReviewService.Review ownNo = reviews.declineChange(tenant, changeId, "Changed my mind about this one.",
                "gw-admin", "sub-1", Instant.now());
        assertThat(ownNo.status()).isEqualTo(SetupReviewService.Status.FORBIDDEN);
        assertThat(ownNo.message()).isEqualTo(
                "Another admin must decide this: you asked for it. To take it back, withdraw it.");
        assertThat(store.all(tenant)).isEmpty();

        // A second admin approves: exactly what was asked applies, naming both admins.
        SetupReviewService.Review approved = reviews.approveChange(tenant, changeId, NOTE, "second-admin", "sub-2",
                Instant.now());
        assertThat(approved.status()).as(String.valueOf(approved.message())).isEqualTo(
                SetupReviewService.Status.DONE);
        assertThat(approved.body()).containsEntry("closedWhy", "EDITED");
        StoredLabel label = label(tenant, "refund_payment");
        assertThat(label.status()).isEqualTo(LabelStatus.APPROVED);
        assertThat(label.riskTier().name()).isEqualTo("MEDIUM");
        assertThat(label.label().targetArg()).isEqualTo("payment_id");
        assertThat(label.approvedBy()).isEqualTo("second-admin");
        assertThat(label.reason()).isEqualTo(REASON);
        assertThat(store.rows(tenant)).filteredOn(r -> r.getId().equals(label.id()))
                .extracting(IntentLabelEntity::getRequestedBy).containsExactly("gw-admin");
        List<IntentReviewEventEntity> history = store.history(tenant, label.id());
        IntentReviewEventEntity wrote = history.get(history.size() - 2);
        IntentReviewEventEntity yes = history.get(history.size() - 1);
        assertThat(wrote.getActor()).as("the asker wrote the change").isEqualTo("gw-admin");
        assertThat(yes.getEventType()).isEqualTo(LabelStore.APPROVED);
        assertThat(yes.getActor()).isEqualTo("second-admin");
        assertThat(yes.getRequestedBy()).isEqualTo("gw-admin");
        assertThat(yes.getReason()).isEqualTo(REASON);

        IntentPendingChangeEntity done = changes.findById(changeId).orElseThrow();
        assertThat(done.getStatus()).isEqualTo(IntentPendingChangeEntity.APPROVED);
        assertThat(done.getWaitingSlot()).isNull();
        assertThat(done.getDecidedBy()).isEqualTo("second-admin");
        assertThat(done.getDecidedBySub()).isEqualTo("sub-2");
        assertThat(done.getDecisionNote()).isEqualTo(NOTE);
        assertThat(done.getAppliedLabelId()).isEqualTo(label.id());
        assertThat(done.getAppliedLabelVersion()).isEqualTo(label.version());
        IntentLabelDraftEntity closed = drafts.findById(d.getId()).orElseThrow();
        assertThat(closed.getStatus()).isEqualTo(IntentLabelDraftEntity.CLOSED);
        assertThat(view.draft(tenant, d.getId()).orElseThrow().get("waiting")).as("closed: nothing waits").isNull();
        assertThat(closed.getReviewedBy()).isEqualTo("second-admin");
        assertThat(closed.getReviewReason()).isEqualTo(REASON);

        // Decided once: approving it again changes nothing.
        SetupReviewService.Review again = reviews.approveChange(tenant, changeId, null, "third-admin", "sub-3",
                Instant.now());
        assertThat(again.status()).isEqualTo(SetupReviewService.Status.CONFLICT);
        assertThat(again.message()).isEqualTo(SetupReviewService.notWaiting(IntentPendingChangeEntity.APPROVED));
        assertThat(label(tenant, "refund_payment").version()).isEqualTo(label.version());
    }

    @Test
    void sendingAndPrivilegeToolsNeedASecondAdminForALooseningButNothingElseDoes() {
        String tenant = tenant();
        keep(tenant, "ops", OPS);
        setup.reconcile(tenant, null, null, Instant.now());

        SetupReviewService.Review grant = reviews.approve(tenant, draft(tenant, "grant_role").getId(),
                new SetupReviewService.ApproveRequest(GRANT_MEDIUM, null, REASON), "gw-admin", "sub-1",
                Instant.now());
        assertThat(grant.status()).as(String.valueOf(grant.body())).isEqualTo(SetupReviewService.Status.WAITING);
        assertThat(grant.message()).contains("a tool that changes privileges,");

        SetupReviewService.Review message = reviews.approve(tenant, draft(tenant, "send_message").getId(),
                new SetupReviewService.ApproveRequest(MESSAGE_AS_READ, null, REASON), "gw-admin", "sub-1",
                Instant.now());
        assertThat(message.status()).as(String.valueOf(message.body())).isEqualTo(
                SetupReviewService.Status.WAITING);
        assertThat(message.message()).contains("a tool that sends,");

        // A loosening of a tool that does none of these needs a reason, and one admin.
        SetupReviewService.Review note = reviews.approve(tenant, draft(tenant, "update_note").getId(),
                new SetupReviewService.ApproveRequest(NOTE_LOW, null, REASON), "gw-admin", "sub-1", Instant.now());
        assertThat(note.status()).as(String.valueOf(note.body())).isEqualTo(SetupReviewService.Status.DONE);
        assertThat(note.body()).containsEntry("secondAdminNeeded", false);
        assertThat(label(tenant, "update_note").riskTier().name()).isEqualTo("LOW");

        // Approving a money tool's label as drafted loosens nothing: one admin, no reason.
        SetupReviewService.Review refund = reviews.approve(tenant, draft(tenant, "refund_payment").getId(),
                new SetupReviewService.ApproveRequest(null, null, null), "gw-admin", "sub-1", Instant.now());
        assertThat(refund.status()).isEqualTo(SetupReviewService.Status.DONE);
        assertThat(label(tenant, "refund_payment").approvedBy()).isEqualTo("gw-admin");

        // What needs a second admin, in plain words, read from the draft alone.
        assertThat(SetupReviewService.secondAdminWhy(draft(tenant, "send_message"), null, null))
                .containsExactly("sends");
        assertThat(SetupReviewService.secondAdminWhy(draft(tenant, "grant_role"), null, null))
                .containsExactly("changes privileges");

        // Both waiting changes are in the inbox.
        assertThat(list(tenant, "waiting")).hasSize(2);
    }

    @Test
    void aChangedToolsDraftThatLoosensTheLabelInForceWaitsForASecondAdminWhenApprovedAsItStands() {
        String tenant = tenant();
        keep(tenant, "ops", OPS);
        setup.reconcile(tenant, null, null, Instant.now());
        IntentLabelDraftEntity first = draft(tenant, "refund_payment");
        SetupReviewService.Review stricter = reviews.approve(tenant, first.getId(),
                new SetupReviewService.ApproveRequest(REFUND_OUTSIDE, null, null), "gw-admin", "sub-1", Instant.now());
        assertThat(stricter.status()).as("stricter than the draft: one admin").as(String.valueOf(stricter.body()))
                .isEqualTo(SetupReviewService.Status.DONE);
        StoredLabel inForce = label(tenant, "refund_payment");
        assertThat(inForce.label().outsideContent()).isTrue();

        // The tool changes; its new draft, as it stands, drops what the label in force says about outside content.
        keep(tenant, "ops", OPS.replace("Refunds a payment.", "Refunds a payment to the customer."));
        setup.reconcile(tenant, null, null, Instant.now());
        IntentLabelDraftEntity changed = draft(tenant, "refund_payment");
        assertThat(changed.getId()).isNotEqualTo(first.getId());
        Map<String, Object> shown = view.draft(tenant, changed.getId()).orElseThrow();
        assertThat(shown).containsEntry("reasonNeeded", true).containsEntry("secondAdminText",
                "This loosens the label of a tool that moves money, so a second admin must approve it. Until then "
                        + "nothing changes.");

        SetupReviewService.Review asDrafted = reviews.approve(tenant, changed.getId(),
                new SetupReviewService.ApproveRequest(null, inForce.version(), REASON), "gw-admin", "sub-1",
                Instant.now());
        assertThat(asDrafted.status()).as(String.valueOf(asDrafted.body())).isEqualTo(
                SetupReviewService.Status.WAITING);
        assertThat(label(tenant, "refund_payment").version()).as("the label in force stays").isEqualTo(
                inForce.version());
        UUID changeId = UUID.fromString((String) ((Map<?, ?>) asDrafted.body().get("waiting")).get("id"));
        assertThat(list(tenant, "waiting")).singleElement().asInstanceOf(MAP).extractingByKey("summary")
                .asInstanceOf(MAP).containsEntry("edited", false).extractingByKey("label").asInstanceOf(MAP)
                .containsEntry("outsideContent", false);

        SetupReviewService.Review approved = reviews.approveChange(tenant, changeId, null, "second-admin", "sub-2",
                Instant.now());
        assertThat(approved.status()).as(String.valueOf(approved.body())).isEqualTo(SetupReviewService.Status.DONE);
        StoredLabel now = label(tenant, "refund_payment");
        assertThat(now.version()).isEqualTo(inForce.version() + 1);
        assertThat(now.label().outsideContent()).isFalse();
        assertThat(now.approvedBy()).isEqualTo("second-admin");
        assertThat(view.draft(tenant, changed.getId()).orElseThrow().get("secondAdminText"))
                .as("closed: nothing to approve").isNull();
    }

    @Test
    void aSecondAdminsApprovalChecksTheChangeAgainAndAppliesNothingWhenTheLabelInForceMovedMeanwhile() {
        String tenant = tenant();
        keep(tenant, "ops", OPS);
        setup.reconcile(tenant, null, null, Instant.now());
        assertThat(reviews.approve(tenant, draft(tenant, "refund_payment").getId(),
                new SetupReviewService.ApproveRequest(REFUND_OUTSIDE, null, null), "gw-admin", "sub-1", Instant.now())
                .status()).isEqualTo(SetupReviewService.Status.DONE);
        StoredLabel inForce = label(tenant, "refund_payment");
        keep(tenant, "ops", OPS.replace("Refunds a payment.", "Refunds a payment to the customer."));
        setup.reconcile(tenant, null, null, Instant.now());
        IntentLabelDraftEntity changed = draft(tenant, "refund_payment");
        SetupReviewService.Review asked = reviews.approve(tenant, changed.getId(),
                new SetupReviewService.ApproveRequest(null, inForce.version(), REASON), "gw-admin", "sub-1",
                Instant.now());
        assertThat(asked.status()).isEqualTo(SetupReviewService.Status.WAITING);
        UUID changeId = UUID.fromString((String) ((Map<?, ?>) asked.body().get("waiting")).get("id"));

        // Meanwhile the label in force moves on, as another review at this address would move it.
        IntentLabelEntity row = labelRows.findById(inForce.id()).orElseThrow();
        row.setVersion(row.getVersion() + 1);
        labelRows.saveAndFlush(row);
        store.forget(tenant);

        SetupReviewService.Review late = reviews.approveChange(tenant, changeId, null, "second-admin", "sub-2",
                Instant.now());
        assertThat(late.status()).isEqualTo(SetupReviewService.Status.CONFLICT);
        assertThat(late.message()).isEqualTo("This change no longer applies as it was asked. The label in force "
                + "changed since the change was asked for. Nothing changed; ask again from the draft.");
        assertThat(changes.findById(changeId).orElseThrow().getStatus()).isEqualTo(IntentPendingChangeEntity.STALE);
        IntentLabelEntity after = labelRows.findById(inForce.id()).orElseThrow();
        assertThat(after.getVersion()).as("nothing applied").isEqualTo(inForce.version() + 1);
        assertThat(LabelStore.stored(after).label().outsideContent()).isTrue();
        assertThat(drafts.findById(changed.getId()).orElseThrow().getStatus()).as("the draft stays for review")
                .isEqualTo(IntentLabelDraftEntity.OPEN);
    }

    @Test
    void aWaitingChangeGoesStaleWhenItsDraftIsDecidedAnotherWayAndExpiresAfterSevenDays() {
        String tenant = tenant();
        keep(tenant, "ops", OPS);
        setup.reconcile(tenant, null, null, Instant.now());

        // Rejected while it waits: the change goes stale, and approving it does nothing.
        IntentLabelDraftEntity refund = draft(tenant, "refund_payment");
        UUID first = waitingId(reviews.approve(tenant, refund.getId(),
                new SetupReviewService.ApproveRequest(REFUND_MEDIUM, null, REASON), "gw-admin", "sub-1",
                Instant.now()));
        assertThat(reviews.reject(tenant, refund.getId(), "Not this way.", "gw-admin", "sub-1", Instant.now())
                .status()).isEqualTo(SetupReviewService.Status.DONE);
        IntentPendingChangeEntity stale = changes.findById(first).orElseThrow();
        assertThat(stale.getStatus()).isEqualTo(IntentPendingChangeEntity.STALE);
        assertThat(stale.getDecisionNote()).isEqualTo(SetupReviewService.DRAFT_MOVED);
        assertThat(reviews.approveChange(tenant, first, null, "second-admin", "sub-2", Instant.now()).message())
                .isEqualTo("This change isn't waiting any more: it no longer applies as it was asked.");
        assertThat(store.all(tenant)).isEmpty();

        // Approved as drafted by another admin while it waits (that loosens nothing, so one admin may): the waiting
        // change goes stale with it, and can't be withdrawn or approved after.
        IntentLabelDraftEntity message = draft(tenant, "send_message");
        UUID second = waitingId(reviews.approve(tenant, message.getId(),
                new SetupReviewService.ApproveRequest(MESSAGE_AS_READ, null, REASON), "gw-admin", "sub-1",
                Instant.now()));
        assertThat(reviews.approve(tenant, message.getId(), new SetupReviewService.ApproveRequest(null, null, null),
                "second-admin", "sub-2", Instant.now()).status()).isEqualTo(SetupReviewService.Status.DONE);
        assertThat(changes.findById(second).orElseThrow().getStatus()).isEqualTo(IntentPendingChangeEntity.STALE);
        assertThat(reviews.withdrawChange(tenant, second, "gw-admin", "sub-1", Instant.now()).status())
                .isEqualTo(SetupReviewService.Status.CONFLICT);
        assertThat(label(tenant, "send_message").label().effect().name()).isEqualTo("SEND");

        // Left waiting seven days: it expires, at decision time and when the inbox is read.
        IntentLabelDraftEntity grant = draft(tenant, "grant_role");
        Instant asked = Instant.now();
        UUID third = waitingId(reviews.approve(tenant, grant.getId(),
                new SetupReviewService.ApproveRequest(GRANT_MEDIUM, null, REASON), "gw-admin", "sub-1", asked));
        Instant late = asked.plus(Duration.ofDays(7)).plusSeconds(1);
        assertThat(reviews.approveChange(tenant, third, null, "second-admin", "sub-2", late).message())
                .isEqualTo(SetupReviewService.EXPIRED_NOW);
        assertThat(changes.findById(third).orElseThrow().getStatus()).isEqualTo(IntentPendingChangeEntity.EXPIRED);
        assertThat(store.all(tenant)).extracting(StoredLabel::key).containsExactly("send_message");

        UUID fourth = waitingId(reviews.approve(tenant, grant.getId(),
                new SetupReviewService.ApproveRequest(GRANT_MEDIUM, null, REASON), "gw-admin", "sub-1", late));
        assertThat(list(tenant, "waiting", late.plus(Duration.ofDays(7)).plusSeconds(1))).isEmpty();
        assertThat(changes.findById(fourth).orElseThrow().getStatus()).isEqualTo(IntentPendingChangeEntity.EXPIRED);
        assertThat(list(tenant, "expired", Instant.now())).hasSize(2);
        assertThat(reviews.changes(tenant, "lost", "sub-1", Instant.now()).status())
                .isEqualTo(SetupReviewService.Status.BAD_REQUEST);
    }

    @Test
    void onlyTheAskerWithdrawsAndAnotherAdminDeclinesWithAReason() {
        String tenant = tenant();
        keep(tenant, "ops", OPS);
        setup.reconcile(tenant, null, null, Instant.now());
        IntentLabelDraftEntity d = draft(tenant, "refund_payment");
        SetupReviewService.ApproveRequest asked = new SetupReviewService.ApproveRequest(REFUND_MEDIUM, null, REASON);

        UUID first = waitingId(reviews.approve(tenant, d.getId(), asked, "gw-admin", "sub-1", Instant.now()));
        SetupReviewService.Review notYours = reviews.withdrawChange(tenant, first, "second-admin", "sub-2",
                Instant.now());
        assertThat(notYours.status()).isEqualTo(SetupReviewService.Status.FORBIDDEN);
        assertThat(notYours.message()).isEqualTo(SetupReviewService.NOT_YOURS);
        assertThat(reviews.withdrawChange(tenant, first, "gw-admin", "sub-1", Instant.now()).status())
                .isEqualTo(SetupReviewService.Status.DONE);
        assertThat(changes.findById(first).orElseThrow().getStatus())
                .isEqualTo(IntentPendingChangeEntity.WITHDRAWN);
        assertThat(drafts.findById(d.getId()).orElseThrow().getStatus()).isEqualTo(IntentLabelDraftEntity.OPEN);

        UUID second = waitingId(reviews.approve(tenant, d.getId(), asked, "gw-admin", "sub-1", Instant.now()));
        for (String bad : new String[]{null, "", "too short", "x".repeat(501), "Line one\u0007 with a bell."}) {
            assertThat(reviews.declineChange(tenant, second, bad, "second-admin", "sub-2", Instant.now()).status())
                    .as(String.valueOf(bad)).isEqualTo(SetupReviewService.Status.BAD_REQUEST);
        }
        assertThat(reviews.approveChange(tenant, second, "\u0000", "second-admin", "sub-2", Instant.now())
                .status()).isEqualTo(SetupReviewService.Status.BAD_REQUEST);
        SetupReviewService.Review declined = reviews.declineChange(tenant, second, "Not without the owner's word.",
                "second-admin", "sub-2", Instant.now());
        assertThat(declined.status()).isEqualTo(SetupReviewService.Status.DONE);
        IntentPendingChangeEntity c = changes.findById(second).orElseThrow();
        assertThat(c.getStatus()).isEqualTo(IntentPendingChangeEntity.DECLINED);
        assertThat(c.getDecidedBy()).isEqualTo("second-admin");
        assertThat(c.getDecisionNote()).isEqualTo("Not without the owner's word.");
        assertThat(drafts.findById(d.getId()).orElseThrow().getStatus()).isEqualTo(IntentLabelDraftEntity.OPEN);
        assertThat(store.all(tenant)).isEmpty();
        assertThat(list(tenant, null)).extracting(m -> m.get("status")).containsExactly("declined", "withdrawn");
    }

    @Test
    void twoSecondAdminsApprovingAtOnceApplyTheChangeOnce() throws Exception {
        String tenant = tenant();
        keep(tenant, "ops", OPS);
        setup.reconcile(tenant, null, null, Instant.now());
        UUID id = waitingId(reviews.approve(tenant, draft(tenant, "refund_payment").getId(),
                new SetupReviewService.ApproveRequest(REFUND_MEDIUM, null, REASON), "gw-admin", "sub-1",
                Instant.now()));
        CountDownLatch go = new CountDownLatch(1);
        ExecutorService pool = Executors.newFixedThreadPool(2);
        try {
            List<Future<SetupReviewService.Review>> both = new ArrayList<>();
            for (String who : List.of("second-admin", "third-admin")) {
                Callable<SetupReviewService.Review> one = () -> {
                    go.await();
                    return reviews.approveChange(tenant, id, null, who, "sub-" + who, Instant.now());
                };
                both.add(pool.submit(one));
            }
            go.countDown();
            List<SetupReviewService.Status> outcomes = new ArrayList<>();
            for (Future<SetupReviewService.Review> f : both) {
                outcomes.add(f.get().status());
            }
            assertThat(outcomes).containsExactlyInAnyOrder(SetupReviewService.Status.DONE,
                    SetupReviewService.Status.CONFLICT);
        } finally {
            pool.shutdownNow();
        }
        StoredLabel label = label(tenant, "refund_payment");
        assertThat(label.version()).isEqualTo(1);
        assertThat(store.history(tenant, label.id())).extracting(IntentReviewEventEntity::getEventType)
                .containsExactly(LabelStore.DRAFTED, LabelStore.APPROVED);
    }

    @Test
    void aDecisionUnderWayHoldsTheChangeSoAnotherAdminsDecisionWaitsAndThenSeesItDecided() throws Exception {
        String tenant = tenant();
        keep(tenant, "ops", OPS);
        setup.reconcile(tenant, null, null, Instant.now());
        UUID id = waitingId(reviews.approve(tenant, draft(tenant, "refund_payment").getId(),
                new SetupReviewService.ApproveRequest(REFUND_MEDIUM, null, REASON), "gw-admin", "sub-1",
                Instant.now()));
        CountDownLatch held = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        ExecutorService pool = Executors.newFixedThreadPool(2);
        try {
            // The asker's withdrawal is under way: it holds the change, and has written nothing yet.
            Future<SetupReviewService.Review> withdraw = pool.submit(() -> new TransactionTemplate(transactions)
                    .execute(s -> {
                        changes.lockForDecision(id, tenant).orElseThrow();
                        held.countDown();
                        try {
                            release.await();
                        } catch (InterruptedException e) {
                            Thread.currentThread().interrupt();
                        }
                        return reviews.withdrawChange(tenant, id, "gw-admin", "sub-1", Instant.now());
                    }));
            assertThat(held.await(10, TimeUnit.SECONDS)).isTrue();
            // Another admin's decline of the same change waits for it, rather than both deciding it.
            Future<SetupReviewService.Review> decline = pool.submit(() -> reviews.declineChange(tenant, id,
                    "Not without the owner's word.", "second-admin", "sub-2", Instant.now()));
            assertThatThrownBy(() -> decline.get(1500, TimeUnit.MILLISECONDS))
                    .as("the decline waits while the change is held").isInstanceOf(TimeoutException.class);
            release.countDown();
            assertThat(withdraw.get(10, TimeUnit.SECONDS).status()).isEqualTo(SetupReviewService.Status.DONE);
            SetupReviewService.Review late = decline.get(10, TimeUnit.SECONDS);
            assertThat(late.status()).isEqualTo(SetupReviewService.Status.CONFLICT);
            assertThat(late.message()).isEqualTo("This change isn't waiting any more: it was withdrawn.");
        } finally {
            release.countDown();
            pool.shutdownNow();
        }
        IntentPendingChangeEntity c = changes.findById(id).orElseThrow();
        assertThat(c.getStatus()).isEqualTo(IntentPendingChangeEntity.WITHDRAWN);
        assertThat(c.getDecidedBy()).isEqualTo("gw-admin");
        assertThat(store.all(tenant)).isEmpty();
    }

    @Test
    void oneTenantNeverSeesOrDecidesAnothersChanges() {
        String tenant = tenant();
        String other = tenant();
        keep(tenant, "ops", OPS);
        setup.reconcile(tenant, null, null, Instant.now());
        UUID id = waitingId(reviews.approve(tenant, draft(tenant, "refund_payment").getId(),
                new SetupReviewService.ApproveRequest(REFUND_MEDIUM, null, REASON), "gw-admin", "sub-1",
                Instant.now()));
        assertThat(list(other, null)).isEmpty();
        assertThat(reviews.approveChange(other, id, null, "x", "sub-x", Instant.now()).status())
                .isEqualTo(SetupReviewService.Status.NOT_FOUND);
        assertThat(reviews.declineChange(other, id, "Not mine to decide here.", "x", "sub-x", Instant.now())
                .status()).isEqualTo(SetupReviewService.Status.NOT_FOUND);
        assertThat(reviews.withdrawChange(other, id, "gw-admin", "sub-1", Instant.now()).status())
                .isEqualTo(SetupReviewService.Status.NOT_FOUND);
        assertThat(changes.findById(id).orElseThrow().getStatus()).isEqualTo(IntentPendingChangeEntity.WAITING);
        assertThat(store.all(other)).isEmpty();
        assertThat(store.all(tenant)).isEmpty();
    }

    // ── Helpers ────────────────────────────────────────────────────────────────────────────────────────

    private static UUID waitingId(SetupReviewService.Review r) {
        assertThat(r.status()).as(String.valueOf(r.message())).isEqualTo(SetupReviewService.Status.WAITING);
        return UUID.fromString((String) ((Map<?, ?>) r.body().get("waiting")).get("id"));
    }

    private List<Map<String, Object>> list(String tenant, String status) {
        return list(tenant, status, Instant.now());
    }

    @SuppressWarnings("unchecked")
    private List<Map<String, Object>> list(String tenant, String status, Instant now) {
        SetupReviewService.Review r = reviews.changes(tenant, status, "sub-1", now);
        assertThat(r.status()).isEqualTo(SetupReviewService.Status.DONE);
        assertThat(r.body()).containsEntry("waitDays", 7);
        return (List<Map<String, Object>>) r.body().get("changes");
    }

    private IntentLabelDraftEntity draft(String tenant, String key) {
        return drafts.findByWsTenantNameAndStatus(tenant, IntentLabelDraftEntity.OPEN).stream()
                .filter(d -> d.getUpstreamKey().equals(key)).findFirst().orElseThrow();
    }

    private StoredLabel label(String tenant, String key) {
        return store.all(tenant).stream().filter(l -> l.key().equals(key)).findFirst().orElseThrow();
    }

    private static String tenant() {
        return "second-db-" + UUID.randomUUID().toString().substring(0, 8);
    }

    private void keep(String tenant, String owner, String saved) {
        List<DeclaredCapability> items = OfflinePins.pinsOf(owner, saved).items();
        Map<String, ListingOutcome> outcomes = new LinkedHashMap<>();
        outcomes.put("TOOL", ListingOutcome.completed(items.size()));
        CapabilitySyncEvent event = new CapabilitySyncEvent(tenant, "MCP", owner, null,
                CapabilitySyncEvent.Trigger.CONNECT, ++sequence, Instant.now(), outcomes, items, List.of(), List.of(),
                "e-" + owner, "https://" + owner + ".example", "2025-06-18", null, null);
        DefaultTransactionDefinition requiresNew = new DefaultTransactionDefinition(
                TransactionDefinition.PROPAGATION_REQUIRES_NEW);
        new TransactionTemplate(transactions, requiresNew).executeWithoutResult(s ->
                snapshotStore.apply(event, Instant.now()));
    }
}
