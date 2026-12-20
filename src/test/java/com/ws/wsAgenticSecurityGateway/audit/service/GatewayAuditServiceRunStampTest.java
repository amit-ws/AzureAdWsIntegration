package com.ws.wsAgenticSecurityGateway.audit.service;

import com.ws.wsAgenticSecurityGateway.audit.constants.AuditEventType;
import com.ws.wsAgenticSecurityGateway.audit.constants.AuditSeverity;
import com.ws.wsAgenticSecurityGateway.audit.constants.AuditStatus;
import com.ws.wsAgenticSecurityGateway.audit.entity.GatewayAuditLog;
import com.ws.wsAgenticSecurityGateway.audit.entity.PdpAuditLog;
import com.ws.wsAgenticSecurityGateway.audit.repository.GatewayAuditLogRepository;
import com.ws.wsAgenticSecurityGateway.audit.repository.PdpAuditLogRepository;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.slf4j.MDC;

import java.time.Instant;
import java.time.LocalDateTime;
import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Every record says which run it belongs to and which intent state decided it (M0b). A record written inside a step
 * takes them from the step's log context, on both the gateway's records and the decision ledger. A record written
 * outside a step (a person's answer, an approved run, an expiry, the side door) keeps its own stamp and never borrows
 * the request's. Only well-formed values are stored; anything else is stored as none, never as an error. A record the
 * database refuses is counted as lost, for its tenant.
 */
class GatewayAuditServiceRunStampTest {

    private static final UUID RUN = UUID.fromString("0b6f3c2a-1d4e-4f5a-8b7c-9d0e1f2a3b4c");

    private final GatewayAuditLogRepository repository = mock(GatewayAuditLogRepository.class);
    private final PdpAuditLogRepository ledger = mock(PdpAuditLogRepository.class);
    private final GatewayAuditService audit = new GatewayAuditService(repository, ledger);

    @BeforeEach
    void setUp() {
        MDC.clear();
    }

    @AfterEach
    void tearDown() {
        MDC.clear();
    }

    private static void inStep(String mode, String version, String source, String run) {
        MDC.put(GatewayAuditService.MDC_INTENT_MODE, mode);
        MDC.put(GatewayAuditService.MDC_MODE_VERSION, version);
        MDC.put(GatewayAuditService.MDC_MODE_SOURCE, source);
        MDC.put(GatewayAuditService.MDC_RUN_ID, run);
    }

    /** A decision: one ledger row and one gateway row. */
    private void decide() {
        audit.auditPdpDecisionRendered("corr-1", "session-1", "advisor", "alphavantage_GLOBAL_QUOTE", "toolCall",
                "ALLOW", "fin-allow-quotes", "matched", "alphavantage", Map.of("decision", "ALLOW"), 3L, "req-1",
                "advisor", LocalDateTime.now(), 4);
    }

    private PdpAuditLog ledgerRow() {
        ArgumentCaptor<PdpAuditLog> saved = ArgumentCaptor.forClass(PdpAuditLog.class);
        verify(ledger).save(saved.capture());
        return saved.getValue();
    }

    private GatewayAuditLog gatewayRow() {
        ArgumentCaptor<GatewayAuditLog> saved = ArgumentCaptor.forClass(GatewayAuditLog.class);
        verify(repository).save(saved.capture());
        return saved.getValue();
    }

    @Test
    @DisplayName("inside a step: the step's state, version, source and run reach both the ledger and the gateway's "
            + "record")
    void fromTheStep() {
        inStep("ON", "4", "STORED", RUN.toString());
        decide();
        PdpAuditLog p = ledgerRow();
        GatewayAuditLog g = gatewayRow();
        assertThat(p.getIntentMode()).isEqualTo("ON");
        assertThat(p.getModeVersion()).isEqualTo(4L);
        assertThat(p.getModeSource()).isEqualTo("STORED");
        assertThat(p.getRunId()).isEqualTo(RUN);
        assertThat(g.getIntentMode()).isEqualTo("ON");
        assertThat(g.getModeVersion()).isEqualTo(4L);
        assertThat(g.getModeSource()).isEqualTo("STORED");
        assertThat(g.getRunId()).isEqualTo(RUN);
    }

    @Test
    @DisplayName("build order step 17: what the step does reaches both the ledger and the gateway's record, in "
            + "every state; a value that isn't an effect is stored as none; a record outside a step never borrows it")
    void stepEffect() {
        for (String mode : new String[]{"OFF", "WATCH", "ON"}) {
            org.mockito.Mockito.clearInvocations(ledger, repository);
            inStep(mode, "4", "STORED", RUN.toString());
            MDC.put(GatewayAuditService.MDC_STEP_EFFECT, "SEND");
            decide();
            assertThat(ledgerRow().getStepEffect()).as(mode).isEqualTo("SEND");
            assertThat(gatewayRow().getStepEffect()).as(mode).isEqualTo("SEND");
        }
        for (String bad : new String[]{"send", "DELETE", "", " READ", "READ;DROP TABLE"}) {
            org.mockito.Mockito.clearInvocations(ledger, repository);
            MDC.put(GatewayAuditService.MDC_STEP_EFFECT, bad);
            decide();
            assertThat(ledgerRow().getStepEffect()).as(bad).isNull();
            assertThat(gatewayRow().getStepEffect()).as(bad).isNull();
        }
        org.mockito.Mockito.clearInvocations(repository);
        MDC.put(GatewayAuditService.MDC_STEP_EFFECT, "WRITE");
        audit.auditIntentApproval(AuditEventType.INTENT_HOLD_ANSWERED, AuditStatus.SUCCESS, "acme", "trace", "corr",
                "amit", "sub", "alphavantage_GLOBAL_QUOTE", "alphavantage", Map.of("answer", "APPROVE"),
                "The person approved this action", LocalDateTime.now(), RunStamp.NONE);
        assertThat(gatewayRow().getStepEffect()).as("an answer outside the step").isNull();
    }

    @Test
    @DisplayName("build order step 35: the label that decided the step (its id and version) reaches both the ledger and "
            + "the gateway's record; a malformed value or half a pair is stored as none; a record outside a step "
            + "never borrows it")
    void stepLabel() {
        UUID label = UUID.randomUUID();
        inStep("ON", "4", "STORED", RUN.toString());
        MDC.put(GatewayAuditService.MDC_LABEL_ID, label.toString());
        MDC.put(GatewayAuditService.MDC_LABEL_VERSION, "3");
        decide();
        assertThat(ledgerRow().getLabelId()).isEqualTo(label);
        assertThat(ledgerRow().getLabelVersion()).isEqualTo(3);
        assertThat(gatewayRow().getLabelId()).isEqualTo(label);
        assertThat(gatewayRow().getLabelVersion()).isEqualTo(3);
        String[][] bad = {{label.toString(), "0"}, {label.toString(), "-1"}, {label.toString(), "x"},
                {label.toString(), "1234567890"}, {label.toString(), " 2"}, {label.toString(), null},
                {"not-an-id", "2"}, {null, "2"}};
        for (String[] b : bad) {
            org.mockito.Mockito.clearInvocations(ledger, repository);
            if (b[0] == null) {
                MDC.remove(GatewayAuditService.MDC_LABEL_ID);
            } else {
                MDC.put(GatewayAuditService.MDC_LABEL_ID, b[0]);
            }
            if (b[1] == null) {
                MDC.remove(GatewayAuditService.MDC_LABEL_VERSION);
            } else {
                MDC.put(GatewayAuditService.MDC_LABEL_VERSION, b[1]);
            }
            decide();
            String as = b[0] + " / " + b[1];
            assertThat(ledgerRow().getLabelId()).as(as).isNull();
            assertThat(ledgerRow().getLabelVersion()).as(as).isNull();
            assertThat(gatewayRow().getLabelId()).as(as).isNull();
            assertThat(gatewayRow().getLabelVersion()).as(as).isNull();
        }
        assertThat(GatewayAuditService.labelVersionValue("999999999")).isEqualTo(999999999);
        assertThat(GatewayAuditService.labelVersionValue(null)).isNull();
        org.mockito.Mockito.clearInvocations(repository);
        MDC.put(GatewayAuditService.MDC_LABEL_ID, label.toString());
        MDC.put(GatewayAuditService.MDC_LABEL_VERSION, "3");
        audit.auditIntentApproval(AuditEventType.INTENT_HOLD_ANSWERED, AuditStatus.SUCCESS, "acme", "trace", "corr",
                "amit", "sub", "alphavantage_GLOBAL_QUOTE", "alphavantage", Map.of("answer", "APPROVE"),
                "The person approved this action", LocalDateTime.now(), RunStamp.NONE);
        assertThat(gatewayRow().getLabelId()).as("an answer outside the step").isNull();
        assertThat(gatewayRow().getLabelVersion()).as("an answer outside the step").isNull();
    }

    @Test
    @DisplayName("build order step 44: the door a step came through reaches both the ledger and the gateway's record; "
            + "a value that isn't an app id is stored as none")
    void stepDoor() {
        inStep("WATCH", "2", "DOOR", RUN.toString());
        MDC.put(GatewayAuditService.MDC_INTENT_DOOR, "agent-console");
        decide();
        assertThat(ledgerRow().getIntentDoor()).isEqualTo("agent-console");
        assertThat(gatewayRow().getIntentDoor()).isEqualTo("agent-console");
        assertThat(ledgerRow().getModeSource()).isEqualTo("DOOR");
        for (String bad : new String[]{"", " agent", "-x", "a b", "x".repeat(129), "door;drop"}) {
            assertThat(GatewayAuditService.doorValue(bad)).as(bad).isNull();
        }
        assertThat(GatewayAuditService.doorValue("mcp-client-stateful")).isEqualTo("mcp-client-stateful");
        assertThat(GatewayAuditService.doorValue(null)).isNull();
    }

    @Test
    @DisplayName("build order step 44: a door's change and an outside change name the door's app in the door column, "
            + "so the Audit Log's door filter finds them; the change is the admin's, the lowering a warning")
    void doorChangeNamesTheDoor() {
        MDC.clear();
        audit.auditIntentDoorChanged("acme", "agent-console", "Agent console", "CHANGED", java.util.List.of("setting"),
                "follow", "watch", 1L, "sub-admin", "gw-admin", "Trying the console in Watch only", "req-1");
        GatewayAuditLog changed = gatewayRow();
        assertThat(changed.getEventType()).isEqualTo(AuditEventType.INTENT_DOOR_CHANGED);
        assertThat(changed.getIntentDoor()).isEqualTo("agent-console");
        assertThat(changed.getUserIdentity()).isEqualTo("gw-admin");
        assertThat(changed.getSeverity()).isEqualTo(AuditSeverity.WARN);
        assertThat(changed.getComment()).isEqualTo("Door Agent console changed (version 1), intent Watch only: Trying "
                + "the console in Watch only");
        org.mockito.Mockito.clearInvocations(repository);
        audit.auditIntentDoorOutsideChange("acme", "support-portal", 3L, 2L);
        GatewayAuditLog outside = gatewayRow();
        assertThat(outside.getEventType()).isEqualTo(AuditEventType.INTENT_DOOR_OUTSIDE_CHANGE);
        assertThat(outside.getIntentDoor()).isEqualTo("support-portal");
        org.mockito.Mockito.clearInvocations(repository);
        audit.auditIntentDoorOutsideChange("acme", "not an app id", 3L, null);
        assertThat(gatewayRow().getIntentDoor()).as("a value that isn't an app id").isNull();
    }

    @Test
    @DisplayName("build order step 45: a door's config pack installed, approved or removed is recorded with who, why "
            + "and which items; items that stop or start deciding again are recorded by the gateway")
    void packChanges() {
        audit.auditIntentPackChanged("acme", "agent-console", "finance", 1, "INSTALLED",
                java.util.List.of("A company", "An order"), java.util.Map.of(), "sub-1", "gw-admin",
                "Setting up the advisor", "req-1");
        GatewayAuditLog installed = gatewayRow();
        assertThat(installed.getEventType()).isEqualTo(AuditEventType.INTENT_PACK_CHANGED);
        assertThat(installed.getSeverity()).isEqualTo(AuditSeverity.INFO);
        assertThat(installed.getIntentDoor()).isEqualTo("agent-console");
        assertThat(installed.getUserIdentity()).isEqualTo("gw-admin");
        assertThat(installed.getAuthIdentity()).isEqualTo("sub-1");
        assertThat(installed.getRequestId()).isEqualTo("req-1");
        assertThat(installed.getComment()).isEqualTo("Config pack finance version 1 installed (2 items to review): "
                + "Setting up the advisor");
        assertThat(String.valueOf(installed.getRequestPayload())).contains("\"items\":[\"A company\",\"An order\"]");

        org.mockito.Mockito.clearInvocations(repository);
        audit.auditIntentPackChanged("acme", "agent-console", "finance", 1, "APPROVED", java.util.List.of("A company"),
                java.util.Map.of("An order", "it changed since the page was read"), "sub-1", "", "Reviewed today",
                null);
        GatewayAuditLog approved = gatewayRow();
        assertThat(approved.getComment()).isEqualTo("1 item of config pack finance version 1 approved: Reviewed today");
        assertThat(approved.getUserIdentity()).as("no display name: the subject").isEqualTo("sub-1");
        assertThat(String.valueOf(approved.getRequestPayload())).contains("it changed since the page was read");

        org.mockito.Mockito.clearInvocations(repository);
        audit.auditIntentPackChanged("acme", "agent-console", "finance", 1, "REMOVED",
                java.util.List.of("A company", "An order", "Orders ask the person"), null, "sub-1", "gw-admin",
                "Moving to a new pack", null);
        GatewayAuditLog removed = gatewayRow();
        assertThat(removed.getSeverity()).isEqualTo(AuditSeverity.WARN);
        assertThat(removed.getComment()).isEqualTo("Config pack finance version 1 removed (3 items): Moving to a new "
                + "pack");

        org.mockito.Mockito.clearInvocations(repository);
        audit.auditIntentPackChanged("acme", "agent-console", "finance", 4, "EDITED",
                java.util.List.of("Request line: research naming companies"), java.util.Map.of(), "sub-1", "gw-admin",
                "Our analysts call it company research", null);
        assertThat(gatewayRow().getComment()).as("build order step 54").isEqualTo("Wording edited in config pack "
                + "finance version 4 (1 item): Our analysts call it company research");
        org.mockito.Mockito.clearInvocations(repository);
        audit.auditIntentPackChanged("acme", "agent-console", "finance", 4, "EDIT_DROPPED",
                java.util.List.of("Request line: research naming companies"), java.util.Map.of(), "sub-1", "gw-admin",
                "Keeping the approved words", null);
        GatewayAuditLog dropped = gatewayRow();
        assertThat(dropped.getComment()).isEqualTo("A waiting wording edit dropped in config pack finance version 4 "
                + "(1 item): Keeping the approved words");
        assertThat(dropped.getSeverity()).isEqualTo(AuditSeverity.INFO);

        org.mockito.Mockito.clearInvocations(repository);
        String changed = "The tool broker_place_order changed since its label was approved; its label waits for review.";
        audit.auditIntentPackItemsState("acme", "agent-console", true, java.util.List.of(
                new GatewayAuditService.PackItemNote("An order", changed)));
        GatewayAuditLog stopped = gatewayRow();
        assertThat(stopped.getEventType()).isEqualTo(AuditEventType.INTENT_PACK_ITEMS_SUSPENDED);
        assertThat(stopped.getStatus()).isEqualTo(AuditStatus.FAILURE);
        assertThat(stopped.getSeverity()).isEqualTo(AuditSeverity.WARN);
        assertThat(stopped.getUserIdentity()).as("no person did it").isNull();
        assertThat(stopped.getComment()).isEqualTo("1 config pack item stopped deciding: An order (The tool "
                + "broker_place_order changed since its label was approved; its label waits for review)");
        assertThat(String.valueOf(stopped.getRequestPayload())).contains("\"title\":\"An order\"")
                .contains("\"why\":\"" + changed + "\"");

        org.mockito.Mockito.clearInvocations(repository);
        audit.auditIntentPackItemsState("acme", "agent-console", true, java.util.List.of(
                new GatewayAuditService.PackItemNote("Place an order", changed),
                new GatewayAuditService.PackItemNote("A report sent", "The tool broker_send_report changed since its "
                        + "label was approved; its label waits for review."),
                new GatewayAuditService.PackItemNote("An order", changed)));
        assertThat(gatewayRow().getComment()).as("each reason once, with the items it stopped").isEqualTo("3 config "
                + "pack items stopped deciding: Place an order, An order (The tool broker_place_order changed since its "
                + "label was approved; its label waits for review); A report sent (The tool broker_send_report changed "
                + "since its label was approved; its label waits for review)");

        org.mockito.Mockito.clearInvocations(repository);
        audit.auditIntentPackItemsState("acme", "not an app id", false, java.util.List.of(
                new GatewayAuditService.PackItemNote("An order", null),
                new GatewayAuditService.PackItemNote("Place an order", null)));
        GatewayAuditLog resumed = gatewayRow();
        assertThat(resumed.getEventType()).isEqualTo(AuditEventType.INTENT_PACK_ITEMS_RESUMED);
        assertThat(resumed.getStatus()).isEqualTo(AuditStatus.SUCCESS);
        assertThat(resumed.getIntentDoor()).isNull();
        assertThat(resumed.getComment()).isEqualTo("2 config pack items decide again: An order, Place an order");
        org.mockito.Mockito.clearInvocations(repository);
        audit.auditIntentPackItemsState("acme", "agent-console", false, java.util.List.of(
                new GatewayAuditService.PackItemNote("An order", null)));
        assertThat(gatewayRow().getComment()).isEqualTo("1 config pack item decides again: An order");
    }

    @Test
    @DisplayName("build order step 44: a door change that may turn its checks down is a warning")
    void doorTurnedDown() {
        assertThat(GatewayAuditService.doorTurnedDown("on", "watch")).isTrue();
        assertThat(GatewayAuditService.doorTurnedDown("on", "off")).isTrue();
        assertThat(GatewayAuditService.doorTurnedDown("watch", "off")).isTrue();
        assertThat(GatewayAuditService.doorTurnedDown("follow", "watch")).isTrue();
        assertThat(GatewayAuditService.doorTurnedDown("follow", "off")).isTrue();
        assertThat(GatewayAuditService.doorTurnedDown(null, "off")).isTrue();
        assertThat(GatewayAuditService.doorTurnedDown("on", "follow")).isTrue();
        assertThat(GatewayAuditService.doorTurnedDown("on", null)).as("removed while On").isTrue();
        assertThat(GatewayAuditService.doorTurnedDown("off", "watch")).isFalse();
        assertThat(GatewayAuditService.doorTurnedDown("watch", "on")).isFalse();
        assertThat(GatewayAuditService.doorTurnedDown("follow", "on")).isFalse();
        assertThat(GatewayAuditService.doorTurnedDown(null, "on")).isFalse();
        assertThat(GatewayAuditService.doorTurnedDown("on", "on")).isFalse();
        assertThat(GatewayAuditService.doorTurnedDown("watch", null)).as("removed from Watch only: the tenant may be "
                + "Off").isTrue();
        assertThat(GatewayAuditService.doorTurnedDown("watch", "follow")).isTrue();
        assertThat(GatewayAuditService.doorTurnedDown("off", "follow")).isFalse();
        assertThat(GatewayAuditService.doorTurnedDown("off", null)).isFalse();
        assertThat(GatewayAuditService.doorTurnedDown(null, "follow")).as("a new door that follows").isFalse();
    }

    @Test
    @DisplayName("no step: nothing is stamped")
    void noStep() {
        decide();
        PdpAuditLog p = ledgerRow();
        assertThat(p.getIntentMode()).isNull();
        assertThat(p.getModeVersion()).isNull();
        assertThat(p.getModeSource()).isNull();
        assertThat(p.getRunId()).isNull();
        assertThat(p.getStepEffect()).isNull();
        assertThat(gatewayRow().getIntentMode()).isNull();
    }

    @Test
    @DisplayName("a state is stored by name whatever its case; a value that isn't a state, version, source or run id "
            + "is stored as none")
    void onlyWellFormedValues() {
        inStep("off", "007", "STORED", RUN.toString().toUpperCase());
        decide();
        PdpAuditLog p = ledgerRow();
        assertThat(p.getIntentMode()).isEqualTo("OFF");
        assertThat(p.getModeVersion()).isEqualTo(7L);
        assertThat(p.getRunId()).isEqualTo(RUN);

        for (String[] bad : new String[][]{
                {"MAYBE", "-1", "stored", "not-a-uuid"},
                {"", "x", "X;DROP TABLE", "1-1-1-1-1"},
                {"ON OFF", "99999999999999999999", "A".repeat(17), RUN.toString().substring(1)},
                {"ON", "4", "STORED", "{" + RUN + "}"}}) {
            org.mockito.Mockito.clearInvocations(ledger, repository);
            inStep(bad[0], bad[1], bad[2], bad[3]);
            decide();
            PdpAuditLog row = ledgerRow();
            if (!"ON".equals(bad[0])) {
                assertThat(row.getIntentMode()).as(bad[0]).isNull();
                assertThat(row.getModeVersion()).as(bad[1]).isNull();
                assertThat(row.getModeSource()).as(bad[2]).isNull();
            }
            assertThat(row.getRunId()).as(bad[3]).isNull();
        }
    }

    @Test
    @DisplayName("outside a step: an answer or an approved run keeps its own stamp, never the request's that "
            + "happens to be running")
    void explicitStamp() {
        inStep("OFF", "9", "STORED", RUN.toString());
        audit.auditIntentApproval(AuditEventType.INTENT_HOLD_ANSWERED, AuditStatus.SUCCESS, "acme", "trace", "corr",
                "amit", "sub", "alphavantage_GLOBAL_QUOTE", "alphavantage", Map.of("answer", "APPROVE"),
                "The person approved this action", LocalDateTime.now(), RunStamp.NONE);
        GatewayAuditLog answered = gatewayRow();
        assertThat(answered.getIntentMode()).isNull();
        assertThat(answered.getModeVersion()).isNull();
        assertThat(answered.getModeSource()).isNull();
        assertThat(answered.getRunId()).isNull();

        org.mockito.Mockito.clearInvocations(repository);
        UUID other = UUID.randomUUID();
        audit.auditIntentApproval(AuditEventType.INTENT_HOLD_RUN, AuditStatus.SUCCESS, "acme", "trace", "corr", null,
                null, "alphavantage_GLOBAL_QUOTE", "alphavantage", Map.of("outcome", "DONE"), "It went through",
                LocalDateTime.now(), new RunStamp(other, "on"));
        GatewayAuditLog ran = gatewayRow();
        assertThat(ran.getIntentMode()).isEqualTo("ON");
        assertThat(ran.getRunId()).isEqualTo(other);
        assertThat(ran.getModeVersion()).as("never the request's").isNull();

        org.mockito.Mockito.clearInvocations(repository);
        audit.auditIntentHold(AuditEventType.INTENT_HOLD_EXPIRED, "acme", null, "corr", null, null, "q", null, null,
                null, null, Map.of(), "Nobody approved this in time", LocalDateTime.now(), null, null);
        assertThat(gatewayRow().getIntentMode()).as("a missing stamp is no stamp").isNull();
    }

    @Test
    @DisplayName("the side door's refusal: On, with no run, even inside another request")
    void sideDoor() {
        inStep("OFF", "2", "STORED", RUN.toString());
        audit.auditIntentSideDoorRefused("acme", "alphavantage", "GLOBAL_QUOTE", "TOOL", "run", "127.0.0.1", "x");
        GatewayAuditLog row = gatewayRow();
        assertThat(row.getIntentMode()).isEqualTo("ON");
        assertThat(row.getRunId()).isNull();
        assertThat(row.getModeVersion()).isNull();
    }

    @Test
    @DisplayName("a record the database refuses is counted as lost, for its tenant, on both tables")
    void lostRecordsCounted() {
        AuditGapTracker gaps = new AuditGapTracker();
        audit.setGapTracker(gaps);
        when(repository.save(any())).thenThrow(new IllegalStateException("database down"));
        when(ledger.save(any())).thenThrow(new IllegalStateException("database down"));
        MDC.put("wsTenant", "acme");
        Instant before = Instant.now();
        decide();
        assertThat(gaps.total()).isEqualTo(2);
        assertThat(gaps.gapsBetween("acme", before, Instant.now())).singleElement().satisfies(g -> {
            assertThat(g.reason()).isEqualTo(AuditGapTracker.Reason.SAVE_FAILED);
            assertThat(g.tenant()).isEqualTo("acme");
            assertThat(g.count()).isEqualTo(2);
        });
        assertThat(gaps.gapsBetween("other", before, Instant.now())).isEmpty();
    }
}
