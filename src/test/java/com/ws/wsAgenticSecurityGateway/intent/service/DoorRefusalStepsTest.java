package com.ws.wsAgenticSecurityGateway.intent.service;

import com.ws.wsAgenticSecurityGateway.intent.wording.ReasonCode;
import com.ws.wsAgenticSecurityGateway.intent.wording.Reason;
import com.ws.wsAgenticSecurityGateway.audit.constants.AuditEventType;
import com.ws.wsAgenticSecurityGateway.audit.error.GatewayErrorCode;
import com.ws.wsAgenticSecurityGateway.audit.repository.GatewayAuditLogRepository;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.model.CapabilityDescriptor;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.service.CapabilityRegistryService;
import com.ws.wsAgenticSecurityGateway.intent.IntentProperties;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskCheck;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskState;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskStep;
import com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityType;
import com.ws.wsAgenticSecurityGateway.security.StsJwtDecoder;
import com.ws.wsAgenticSecurityGateway.sts.model.TaskRefClaim;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.data.jpa.repository.Query;

import java.lang.reflect.Method;
import java.time.Instant;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * A call a door refused for who was asking, inside a person's request, shows on that request as a step that wasn't run,
 * with why (build order step 48): only on the person's own request, named by a pass the gateway issued for the call's
 * tenant, checked as every step's request is, and in the step list's own plain words.
 */
class DoorRefusalStepsTest {

    private static final String TENANT = "amitdev.local";
    private static final String ISSUER = "https://gateway.local/sts/" + TENANT;
    private static final String S256 = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ";
    private static final String PERSON = "b0b3f86b-f5f0-4c8d-b3f9-106405c23444";
    private static final String IDP = "https://idp.local/realms/demo";

    private final TaskStateRegistry states = new TaskStateRegistry(new IntentProperties());
    private final TaskStore tasks = mock(TaskStore.class);
    private final StsJwtDecoder sts = mock(StsJwtDecoder.class);
    private final CapabilityRegistryService registry = mock(CapabilityRegistryService.class);
    private final DoorRefusalSteps steps = new DoorRefusalSteps(states, tasks, sts, registry);
    private final UUID taskId = UUID.randomUUID();
    private TaskState state;

    @BeforeEach
    void setUp() {
        when(sts.handles(ISSUER)).thenReturn(true);
        state = states.register(taskId, Instant.now().plusSeconds(900));
        whenChecked(TaskCheck.Result.VALID);
        when(registry.lookupByPublicName("market-data.quote")).thenReturn(Optional.of(CapabilityDescriptor.builder()
                .publicName("market-data.quote").originalName("quote").serverConfigName("market-data")
                .type(CapabilityDescriptor.CapabilityType.SKILL).build()));
        when(registry.lookupByPublicName("broker__place_order")).thenReturn(Optional.of(CapabilityDescriptor.builder()
                .publicName("broker__place_order").originalName("place_order").serverConfigName("broker")
                .type(CapabilityDescriptor.CapabilityType.TOOL).build()));
    }

    private void whenChecked(TaskCheck.Result result) {
        when(tasks.check(eq(taskId), eq(S256), eq(PERSON), eq(IDP), eq(TENANT), any(Instant.class), eq(false)))
                .thenReturn(TaskCheck.of(result));
    }

    /** The claims of a pass the gateway issued to an agent for the person's request. */
    private Map<String, Object> pass() {
        Map<String, Object> claims = new HashMap<>();
        claims.put("sub", PERSON);
        claims.put("ws_tenant", TENANT);
        claims.put(TaskRefClaim.NAME, TaskRefClaim.toClaim(taskId, S256));
        claims.put("act_chain", List.of(
                Map.of("id", PERSON, "type", "human", "verified", true, "idp", IDP, "username", "amit"),
                Map.of("id", "advisor", "type", "agent", "verified", true, "workload_id", "advisor")));
        return claims;
    }

    private List<TaskStep> filed() {
        return state.stepLog();
    }

    @Test
    void aRevokedHandoverShowsOnThePersonsRequestAsNotRun() {
        steps.refused(pass(), ISSUER, TENANT, CapabilityType.SKILL, "market-data.quote", GatewayErrorCode.TOKEN_REVOKED);

        assertThat(filed()).singleElement().satisfies(step -> {
            assertThat(step.kind()).isEqualTo("agent");
            assertThat(step.service()).isEqualTo("market-data");
            assertThat(step.action()).isEqualTo("quote");
            assertThat(step.status()).isEqualTo(TaskStep.Status.NOT_RUN);
            assertThat(step.reason()).isEqualTo("an administrator revoked this request's access");
            assertThat(step.ruleKind()).as("the door decided (build order step 53)")
                    .isEqualTo(com.ws.wsAgenticSecurityGateway.intent.model.RuleKind.DOOR);
            assertThat(step.fromYou()).isFalse();
            assertThat(step.holdId()).isNull();
        });
    }

    @Test
    void aRefusedToolCallShowsAsATool() {
        steps.refused(pass(), ISSUER, TENANT, CapabilityType.TOOL, "broker__place_order", GatewayErrorCode.HUMAN_BLOCKED);

        assertThat(filed()).singleElement().satisfies(step -> {
            assertThat(step.kind()).isEqualTo("tool");
            assertThat(step.service()).isEqualTo("broker");
            assertThat(step.action()).isEqualTo("place_order");
            assertThat(step.reason()).isEqualTo("your account was blocked by an administrator");
        });
    }

    @Test
    void eachWhoIsAskingRefusalHasItsOwnWords() {
        assertThat(StepWords.refusedAtDoor(GatewayErrorCode.HUMAN_BLOCKED))
                .isEqualTo(new Reason(ReasonCode.DOOR_PERSON_BLOCKED, "your account was blocked by an administrator"));
        assertThat(StepWords.refusedAtDoor(GatewayErrorCode.HUMAN_PENDING_APPROVAL))
                .isEqualTo(new Reason(ReasonCode.DOOR_PERSON_WAITING, "your account was waiting for an administrator's approval"));
        assertThat(StepWords.refusedAtDoor(GatewayErrorCode.TOKEN_REVOKED))
                .isEqualTo(new Reason(ReasonCode.DOOR_ACCESS_REVOKED, "an administrator revoked this request's access"));
        assertThat(StepWords.refusedAtDoor(GatewayErrorCode.NHI_BLOCKED))
                .isEqualTo(new Reason(ReasonCode.DOOR_SERVICE_BLOCKED, "the calling agent's service identity was blocked by an administrator"));
        assertThat(StepWords.refusedAtDoor(GatewayErrorCode.NHI_PENDING_APPROVAL))
                .isEqualTo(new Reason(ReasonCode.DOOR_SERVICE_WAITING, "the calling agent's service identity was waiting for an administrator's approval"));
        assertThat(StepWords.refusedAtDoor(GatewayErrorCode.AGENT_BLOCKED))
                .isEqualTo(new Reason(ReasonCode.DOOR_AGENT_BLOCKED, "the calling agent was blocked by an administrator"));
        assertThat(StepWords.refusedAtDoor(GatewayErrorCode.AGENT_PENDING_APPROVAL))
                .isEqualTo(new Reason(ReasonCode.DOOR_AGENT_WAITING, "the calling agent was waiting for an administrator's approval"));
        assertThat(StepWords.refusedAtDoor(GatewayErrorCode.AGENT_DEPROVISIONED))
                .isEqualTo(new Reason(ReasonCode.DOOR_AGENT_REMOVED, "the calling agent was removed by an administrator"));
        // A session's own refusals, the tenant rule and everything else aren't about who is asking: nothing is filed.
        for (GatewayErrorCode other : List.of(GatewayErrorCode.REQUEST_TIMEOUT, GatewayErrorCode.TENANT_MISMATCH,
                GatewayErrorCode.TENANT_UNKNOWN, GatewayErrorCode.SENDER_CONSTRAINT_VIOLATION,
                GatewayErrorCode.PDP_DENIED, GatewayErrorCode.INTERNAL_ERROR)) {
            assertThat(StepWords.refusedAtDoor(other)).as(other.name()).isNull();
        }
        assertThat(StepWords.refusedAtDoor(null)).isNull();

        steps.refused(pass(), ISSUER, TENANT, CapabilityType.SKILL, "market-data.quote", GatewayErrorCode.TENANT_MISMATCH);
        assertThat(filed()).isEmpty();
    }

    @Test
    void onlyAPassTheGatewayIssuedForThisTenantNamesARequest() {
        // A sign-in the gateway didn't issue (the person's own, or another issuer's) names no request.
        steps.refused(pass(), "https://idp.local/realms/demo", TENANT, CapabilityType.SKILL, "market-data.quote",
                GatewayErrorCode.HUMAN_BLOCKED);
        steps.refused(pass(), null, TENANT, CapabilityType.SKILL, "market-data.quote", GatewayErrorCode.HUMAN_BLOCKED);
        // Issued for another tenant, or this call's tenant unknown.
        steps.refused(pass(), ISSUER, "other.local", CapabilityType.SKILL, "market-data.quote",
                GatewayErrorCode.HUMAN_BLOCKED);
        steps.refused(pass(), ISSUER, null, CapabilityType.SKILL, "market-data.quote", GatewayErrorCode.HUMAN_BLOCKED);
        // No reference, or one that isn't exactly {id, s256}.
        Map<String, Object> none = pass();
        none.remove(TaskRefClaim.NAME);
        steps.refused(none, ISSUER, TENANT, CapabilityType.SKILL, "market-data.quote", GatewayErrorCode.HUMAN_BLOCKED);
        Map<String, Object> extra = pass();
        extra.put(TaskRefClaim.NAME, Map.of("id", taskId.toString(), "s256", S256, "more", "x"));
        steps.refused(extra, ISSUER, TENANT, CapabilityType.SKILL, "market-data.quote", GatewayErrorCode.HUMAN_BLOCKED);
        steps.refused(null, ISSUER, TENANT, CapabilityType.SKILL, "market-data.quote", GatewayErrorCode.HUMAN_BLOCKED);

        assertThat(filed()).isEmpty();
        verify(tasks, never()).check(any(), any(), any(), any(), any(), any(), anyBoolean());
    }

    @Test
    void onlyThePersonsOwnRequest() {
        // The chain's root must be a verified person, and the request check must say the request is theirs.
        Map<String, Object> unverified = pass();
        unverified.put("act_chain", List.of(Map.of("id", PERSON, "type", "human", "verified", false, "idp", IDP)));
        steps.refused(unverified, ISSUER, TENANT, CapabilityType.SKILL, "market-data.quote",
                GatewayErrorCode.HUMAN_BLOCKED);
        Map<String, Object> service = pass();
        service.put("act_chain", List.of(Map.of("id", "svc-1", "type", "nhi", "verified", true)));
        steps.refused(service, ISSUER, TENANT, CapabilityType.SKILL, "market-data.quote",
                GatewayErrorCode.HUMAN_BLOCKED);
        Map<String, Object> noChain = pass();
        noChain.remove("act_chain");
        steps.refused(noChain, ISSUER, TENANT, CapabilityType.SKILL, "market-data.quote",
                GatewayErrorCode.HUMAN_BLOCKED);
        assertThat(filed()).isEmpty();

        for (TaskCheck.Result notTheirs : List.of(TaskCheck.Result.WRONG_OWNER, TaskCheck.Result.WRONG_TENANT,
                TaskCheck.Result.TOKEN_MISMATCH, TaskCheck.Result.EDITED, TaskCheck.Result.NONE)) {
            whenChecked(notTheirs);
            steps.refused(pass(), ISSUER, TENANT, CapabilityType.SKILL, "market-data.quote",
                    GatewayErrorCode.HUMAN_BLOCKED);
            assertThat(filed()).as(notTheirs.name()).isEmpty();
        }
        when(tasks.check(eq(taskId), eq(S256), eq(PERSON), eq(IDP), eq(TENANT), any(Instant.class), eq(false)))
                .thenReturn(null);
        steps.refused(pass(), ISSUER, TENANT, CapabilityType.SKILL, "market-data.quote", GatewayErrorCode.HUMAN_BLOCKED);
        assertThat(filed()).isEmpty();
    }

    @Test
    void theirRequestStoppedRevokedOrEndedStillShowsIt() {
        for (TaskCheck.Result theirs : List.of(TaskCheck.Result.STOPPED, TaskCheck.Result.REVOKED,
                TaskCheck.Result.EXPIRED)) {
            whenChecked(theirs);
            steps.refused(pass(), ISSUER, TENANT, CapabilityType.SKILL, "market-data.quote",
                    GatewayErrorCode.HUMAN_BLOCKED);
        }
        // The same refusal again is one row, counted.
        assertThat(filed()).singleElement().satisfies(step -> assertThat(step.count()).isEqualTo(3));
    }

    @Test
    void aRequestTheGatewayDoesntHoldGetsNothing() {
        UUID other = UUID.randomUUID();
        Map<String, Object> claims = pass();
        claims.put(TaskRefClaim.NAME, TaskRefClaim.toClaim(other, S256));
        steps.refused(claims, ISSUER, TENANT, CapabilityType.SKILL, "market-data.quote", GatewayErrorCode.HUMAN_BLOCKED);

        assertThat(states.find(other)).isEmpty(); // never created here
        assertThat(filed()).isEmpty();
        verify(tasks, never()).check(any(), anyString(), any(), any(), any(), any(), anyBoolean());
    }

    @Test
    void namedAsAnyStepIs() {
        // A name the registry doesn't know keeps its own plain name; a read is named by its kind; a name that isn't
        // plain isn't shown.
        steps.refused(pass(), ISSUER, TENANT, CapabilityType.SKILL, "gone.skill", GatewayErrorCode.HUMAN_BLOCKED);
        steps.refused(pass(), ISSUER, TENANT, CapabilityType.RESOURCE, "file:///etc/hosts",
                GatewayErrorCode.TOKEN_REVOKED);
        steps.refused(pass(), ISSUER, TENANT, CapabilityType.TOOL, "a name <with> words", GatewayErrorCode.NHI_BLOCKED);
        steps.refused(pass(), ISSUER, TENANT, CapabilityType.SKILL, null, GatewayErrorCode.AGENT_BLOCKED);

        assertThat(filed()).extracting(TaskStep::kind, TaskStep::service, TaskStep::action).containsExactly(
                org.assertj.core.groups.Tuple.tuple("agent", null, "gone.skill"),
                org.assertj.core.groups.Tuple.tuple("resource", null, null),
                org.assertj.core.groups.Tuple.tuple("tool", null, null),
                org.assertj.core.groups.Tuple.tuple("agent", null, null));
    }

    @Test
    void neverThrows() {
        when(tasks.check(any(), any(), any(), any(), any(), any(), anyBoolean())).thenThrow(new IllegalStateException());
        assertThatCode(() -> steps.refused(pass(), ISSUER, TENANT, CapabilityType.SKILL, "market-data.quote",
                GatewayErrorCode.HUMAN_BLOCKED)).doesNotThrowAnyException();
        when(registry.lookupByPublicName(anyString())).thenThrow(new IllegalStateException());
        doReturn(TaskCheck.of(TaskCheck.Result.VALID)).when(tasks)
                .check(any(), any(), any(), any(), any(), any(), anyBoolean());
        assertThatCode(() -> steps.refused(pass(), ISSUER, TENANT, CapabilityType.SKILL, "market-data.quote",
                GatewayErrorCode.HUMAN_BLOCKED)).doesNotThrowAnyException();
        assertThat(filed()).isEmpty();
    }

    @Test
    void aRefusedStepIsACallRefusedForWhoWasAsking() {
        assertThat(DoorRefusalSteps.isRefusedStep(AuditEventType.AGENT_CONNECTION_REJECTED, "message/send",
                GatewayErrorCode.TOKEN_REVOKED.getCode())).isTrue();
        assertThat(DoorRefusalSteps.isRefusedStep(AuditEventType.HUMAN_CONNECTION_REJECTED, "tools/call",
                GatewayErrorCode.HUMAN_BLOCKED.getCode())).isTrue();
        assertThat(DoorRefusalSteps.isRefusedStep(AuditEventType.NHI_CONNECTION_REJECTED, "prompts/get",
                GatewayErrorCode.NHI_PENDING_APPROVAL.getCode())).isTrue();
        // A tool session's opening the door refused for the pass, the person or the service identity: for an agent that
        // opens one per call, the call it stopped.
        assertThat(DoorRefusalSteps.isRefusedStep(AuditEventType.AGENT_CONNECTION_REJECTED, "initialize",
                GatewayErrorCode.TOKEN_REVOKED.getCode())).isTrue();
        assertThat(DoorRefusalSteps.isRefusedStep(AuditEventType.HUMAN_CONNECTION_REJECTED, "initialize",
                GatewayErrorCode.HUMAN_BLOCKED.getCode())).isTrue();
        assertThat(DoorRefusalSteps.isRefusedStep(AuditEventType.NHI_CONNECTION_REJECTED, "initialize",
                GatewayErrorCode.NHI_BLOCKED.getCode())).isTrue();
        // An opening by a blocked or removed agent goes through, flagged; the call on it is the refused step.
        assertThat(DoorRefusalSteps.isRefusedStep(AuditEventType.AGENT_CONNECTION_REJECTED, "initialize",
                GatewayErrorCode.AGENT_BLOCKED.getCode())).isFalse();
        assertThat(DoorRefusalSteps.isRefusedStep(AuditEventType.AGENT_CONNECTION_REJECTED, "initialize",
                GatewayErrorCode.AGENT_DEPROVISIONED.getCode())).isFalse();
        // A list, a method nobody named, another kind of record, a code that isn't who is asking.
        assertThat(DoorRefusalSteps.isRefusedStep(AuditEventType.HUMAN_CONNECTION_REJECTED, "tools/list",
                GatewayErrorCode.HUMAN_BLOCKED.getCode())).isFalse();
        assertThat(DoorRefusalSteps.isRefusedStep(AuditEventType.HUMAN_CONNECTION_REJECTED, null,
                GatewayErrorCode.HUMAN_BLOCKED.getCode())).isFalse();
        assertThat(DoorRefusalSteps.isRefusedStep(AuditEventType.SERVER_REQUEST_REJECTED, "tools/call",
                GatewayErrorCode.HUMAN_BLOCKED.getCode())).isFalse();
        assertThat(DoorRefusalSteps.isRefusedStep(AuditEventType.AGENT_CONNECTION_REJECTED, "tools/call",
                GatewayErrorCode.SENDER_CONSTRAINT_VIOLATION.getCode())).isFalse();
        assertThat(DoorRefusalSteps.isRefusedStep(AuditEventType.AGENT_CONNECTION_REJECTED, "tools/call", null))
                .isFalse();
        assertThat(DoorRefusalSteps.isRefusedStep(null, "tools/call", GatewayErrorCode.HUMAN_BLOCKED.getCode()))
                .isFalse();
    }

    /**
     * The request lists count refused steps in the database with the same records, methods and codes the step list
     * files them by: a code or a method in one and not the other would make the list and the box disagree.
     */
    @Test
    void theCountQueryMatchesTheStepRules() throws Exception {
        Method count = GatewayAuditLogRepository.class.getMethod("countRunSteps", String.class,
                java.util.Collection.class);
        String sql = count.getAnnotation(Query.class).value();
        Matcher door = Pattern.compile("event_type IN \\(([^)]*)\\) AND \\(\\(protocol_method IN \\(([^)]*)\\) AND "
                + "error_code IN \\(([^)]*)\\)\\) OR \\(protocol_method = '([^']*)' AND error_code IN \\(([^)]*)\\)\\)\\)")
                .matcher(sql);
        assertThat(door.find()).as("the door's column in " + sql).isTrue();

        assertThat(quoted(door.group(1))).containsExactlyInAnyOrder("HUMAN_CONNECTION_REJECTED",
                "NHI_CONNECTION_REJECTED", "AGENT_CONNECTION_REJECTED");
        // The calls, with every code the step list words.
        assertThat(quoted(door.group(2))).isEqualTo(new TreeSet<>(DoorRefusalSteps.STEP_METHODS));
        Set<Integer> worded = Arrays.stream(GatewayErrorCode.values()).filter(c -> StepWords.refusedAtDoor(c) != null)
                .map(GatewayErrorCode::getCode).collect(Collectors.toCollection(TreeSet::new));
        assertThat(codes(door.group(3))).isEqualTo(worded);
        // The openings, only with the refusals of an opening that are a step.
        assertThat(door.group(4)).isEqualTo(DoorRefusalSteps.OPENING);
        assertThat(codes(door.group(5))).isEqualTo(DoorRefusalSteps.OPENING_REFUSALS.stream()
                .map(GatewayErrorCode::getCode).collect(Collectors.toCollection(TreeSet::new)));
        assertThat(worded).containsAll(codes(door.group(5)));
    }

    private static Set<Integer> codes(String list) {
        return Arrays.stream(list.split(",")).map(String::trim).map(Integer::valueOf)
                .collect(Collectors.toCollection(TreeSet::new));
    }

    private static Set<String> quoted(String list) {
        return Arrays.stream(list.split(",")).map(String::trim).map(x -> x.replace("'", ""))
                .collect(Collectors.toCollection(TreeSet::new));
    }
}
