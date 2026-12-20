package com.ws.wsAgenticSecurityGateway.intent.controller;

import com.ws.wsAgenticSecurityGateway.intent.kind.TestKinds;
import com.ws.wsAgenticSecurityGateway.intent.setup.TestLabels;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.ws.wsAgenticSecurityGateway.agentRegistry.repository.GatewayHumanUserRepository;
import com.ws.wsAgenticSecurityGateway.audit.constants.AuditEventType;
import com.ws.wsAgenticSecurityGateway.audit.entity.GatewayAuditLog;
import com.ws.wsAgenticSecurityGateway.audit.service.AuditQueryService;
import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.intent.IntentProperties;
import com.ws.wsAgenticSecurityGateway.intent.mode.IntentMode;
import com.ws.wsAgenticSecurityGateway.intent.mode.IntentModeSource;
import com.ws.wsAgenticSecurityGateway.intent.mode.StepMode;
import com.ws.wsAgenticSecurityGateway.intent.service.ApprovalGuard;
import com.ws.wsAgenticSecurityGateway.intent.service.ApprovalService;
import com.ws.wsAgenticSecurityGateway.intent.service.MyRequestsService;
import com.ws.wsAgenticSecurityGateway.intent.service.HoldService;
import com.ws.wsAgenticSecurityGateway.intent.service.HoldStore;
import com.ws.wsAgenticSecurityGateway.intent.service.IntentFactsService;
import com.ws.wsAgenticSecurityGateway.intent.service.PersonTrailService;
import com.ws.wsAgenticSecurityGateway.intent.service.PendingTurnStops;
import com.ws.wsAgenticSecurityGateway.intent.service.RequestStopService;
import com.ws.wsAgenticSecurityGateway.intent.service.TaskStateRegistry;
import com.ws.wsAgenticSecurityGateway.intent.service.TaskStore;
import com.ws.wsAgenticSecurityGateway.intent.service.TaskViewService;
import com.ws.wsAgenticSecurityGateway.orchestration.HopOrchestrator;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import java.time.Instant;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * The person's routes in each intent state (M0b step 5), through the real controllers and services: the approvals list
 * says whether the person's own tenant is On, read on every call, and still lists waiting cards outside On; a turn with
 * no request on record answers 404 with {@code "intent": "off"}; the trail read answers the same in every state and
 * returns only its own fields, never a would-have field. Stop by state is covered in ApprovalServiceTest (SK12).
 */
class PersonRoutesStateTest {

    private static final ObjectMapper JSON = new ObjectMapper();
    private static final String ISS = "http://localhost:8180/realms/ws-gateway";
    private static final String TRACE = "4bf92f3577b34da6a3ce929d0e0e4736";
    private static final ApprovalGuard.Person AMIT =
            new ApprovalGuard.Person("sub-amit", ISS, "amitdev.local", "amit", null);
    private static final ApprovalGuard.Person OTHER =
            new ApprovalGuard.Person("sub-dana", ISS, "tenant.b", "dana", null);

    private final ApprovalGuard guard = mock(ApprovalGuard.class);
    private final HoldStore holds = mock(HoldStore.class);
    private final TaskStore tasks = mock(TaskStore.class);
    private final AuditQueryService audit = mock(AuditQueryService.class);
    private final Map<String, IntentMode> states = new HashMap<>();
    private final List<GatewayAuditLog> rows = new ArrayList<>();
    private MockMvc mvc;

    /** Each tenant in the state the test puts it in (Off when not named); the strictest is On if any tenant is. */
    private final IntentModeSource source = new IntentModeSource() {
        @Override
        public StepMode modeFor(String tenant) {
            return new StepMode(tenant, states.getOrDefault(tenant, IntentMode.OFF), 1L, StepMode.Source.STORED);
        }

        @Override
        public IntentMode strictest() {
            return states.containsValue(IntentMode.ON) ? IntentMode.ON : IntentMode.OFF;
        }

        @Override
        public IntentMode startingValue() {
            return IntentMode.OFF;
        }
    };

    @BeforeEach
    void setUp() {
        IntentProperties props = new IntentProperties();
        ApprovalService approvals = new ApprovalService(holds, mock(HoldService.class), tasks,
                mock(TaskStateRegistry.class), mock(HopOrchestrator.class), mock(GatewayAuditService.class), props,
                TestLabels.fake().catalog());
        approvals.setKinds(TestKinds.financeEverywhere());
        approvals.setIntentModeSource(source);
        TaskViewService view = new TaskViewService(tasks, mock(TaskStateRegistry.class), holds,
                mock(IntentFactsService.class), props);
        PersonTrailService trail = new PersonTrailService(audit, mock(GatewayHumanUserRepository.class));
        RequestStopService stops = new RequestStopService(tasks, mock(TaskStateRegistry.class), mock(HoldService.class),
                new PendingTurnStops(), mock(GatewayAuditService.class), props);
        stops.setIntentModeSource(source);
        mvc = MockMvcBuilders.standaloneSetup(new ApprovalController(guard, approvals),
                new TaskController(guard, view, trail, stops, mock(MyRequestsService.class))).build();
        when(audit.getTraceChain(TRACE)).thenReturn(rows);
    }

    private void signedInAs(ApprovalGuard.Person p) {
        when(guard.check(any(), anyBoolean(), any())).thenReturn(new ApprovalGuard.Result(p, null));
    }

    @Test
    @DisplayName("the approvals list says whether the person's own tenant is On, read on every call, so a switch "
            + "shows without a new sign-in")
    void approvalsList_saysThePersonsTenantState() throws Exception {
        signedInAs(AMIT);
        states.put("amitdev.local", IntentMode.ON);
        mvc.perform(get("/api/approvals")).andExpect(status().isOk()).andExpect(jsonPath("$.intent").value("on"));

        states.put("amitdev.local", IntentMode.OFF);
        mvc.perform(get("/api/approvals")).andExpect(status().isOk()).andExpect(jsonPath("$.intent").value("off"));

        states.put("amitdev.local", IntentMode.ON);
        signedInAs(OTHER);
        mvc.perform(get("/api/approvals")).andExpect(status().isOk())
                .andExpect(jsonPath("$.intent").value("off"));
    }

    @Test
    @DisplayName("the approvals list still reads the person's waiting cards outside On: a card can outlive a switch "
            + "to Off")
    void approvalsList_readsWaitingCardsInEveryState() throws Exception {
        signedInAs(AMIT);
        for (IntentMode mode : new IntentMode[]{IntentMode.ON, IntentMode.OFF}) {
            states.put("amitdev.local", mode);
            mvc.perform(get("/api/approvals")).andExpect(status().isOk())
                    .andExpect(jsonPath("$.approvals").isArray())
                    .andExpect(jsonPath("$.recent").isArray());
        }
        verify(holds, times(2)).pendingForOwner(eq("amitdev.local"), eq("sub-amit"), any(Instant.class));
    }

    @Test
    @DisplayName("a turn with no request on record answers 404 with intent off, in every state")
    void turnWithNoRequest_404_intentOff() throws Exception {
        signedInAs(AMIT);
        for (IntentMode mode : new IntentMode[]{IntentMode.ON, IntentMode.OFF}) {
            states.put("amitdev.local", mode);
            mvc.perform(get("/api/tasks/turn/turn-1")).andExpect(status().isNotFound())
                    .andExpect(jsonPath("$.error").value("This request wasn't found."))
                    .andExpect(jsonPath("$.intent").value("off"));
        }
    }

    @Test
    @DisplayName("M1: the request Stop answers in every state, in the words for the person's own tenant's state at "
            + "that moment, the same whether or not the turn has a request; a turn id the console can't make gets 404")
    void requestStop_answersInEveryState() throws Exception {
        signedInAs(AMIT);
        String on = "Stopped. Nothing more will run for this request.";
        String notOn = "Stopped. The assistant won't start anything new for this message, but task checks are off "
                + "right now, so work it already handed to other agents may still finish.";
        Map<IntentMode, String> expected = Map.of(IntentMode.ON, on, IntentMode.WATCH, notOn, IntentMode.OFF, notOn);
        int i = 0;
        for (IntentMode mode : IntentMode.values()) {
            states.put("amitdev.local", mode);
            mvc.perform(post("/api/tasks/turn/turn-s" + (i++) + "/stop")).andExpect(status().isOk())
                    .andExpect(jsonPath("$.outcome").value("stopped"))
                    .andExpect(jsonPath("$.message").value(expected.get(mode)));
        }
        states.put("amitdev.local", IntentMode.OFF);
        states.put("tenant.b", IntentMode.ON);
        mvc.perform(post("/api/tasks/turn/turn-x/stop")).andExpect(status().isOk())
                .andExpect(jsonPath("$.message").value(notOn));
        mvc.perform(post("/api/tasks/turn/{turnId}/stop", "has space")).andExpect(status().isNotFound())
                .andExpect(jsonPath("$.error").value("This request wasn't found."));
        mvc.perform(post("/api/tasks/turn/" + "t".repeat(65) + "/stop")).andExpect(status().isNotFound());
    }

    @Test
    @DisplayName("the trail read answers the same in every state, with only its own fields: never a would-have field")
    void trail_sameInEveryState_onlyItsOwnFields() throws Exception {
        signedInAs(AMIT);
        String person = "{'id':'sub-amit','type':'human','verified':true,'idp':'" + ISS + "'}";
        rows.add(GatewayAuditLog.builder().eventType(AuditEventType.PDP_EVALUATION_REQUESTED).correlationId("c1")
                .requestPayload(json("{'agentName':'advisor','argumentsFlat':'words','actChain':[" + person + "]}"))
                .timestamp(LocalDateTime.of(2026, 12, 13, 10, 0, 1)).build());
        rows.add(GatewayAuditLog.builder().eventType(AuditEventType.PDP_DECISION_RENDERED).correlationId("c1")
                .agentName("advisor").capabilityName("alphavantage_GLOBAL_QUOTE").protocol("MCP").pdpDecision("ALLOW")
                .responsePayload(json("{'decision':'ALLOW','reason':'a policy reason','matchedPolicies':['p-1'],"
                        + "'wouldHave':{'decision':'DENY'},'would_decision':'DENY'}"))
                .timestamp(LocalDateTime.of(2026, 12, 13, 10, 0, 2)).build());

        states.put("amitdev.local", IntentMode.ON);
        String on = mvc.perform(get("/api/tasks/trace/" + TRACE)).andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();
        states.put("amitdev.local", IntentMode.OFF);
        String off = mvc.perform(get("/api/tasks/trace/" + TRACE)).andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();
        assertThat(off).isEqualTo(on);

        JsonNode body = JSON.readTree(on);
        assertThat(body.get("rows")).hasSize(2);
        assertThat(keys(body.get("rows").get(0))).containsExactly("correlationId", "eventType", "requestPayload",
                "timestamp");
        assertThat(keys(body.get("rows").get(1))).containsExactly("agentName", "capabilityName", "correlationId",
                "eventType", "pdpDecision", "protocol", "responsePayload", "timestamp");
        assertThat(keys(body.get("rows").get(1).get("responsePayload"))).containsExactly("decision", "denied",
                "hasErrors", "matchedPolicies");
        assertThat(allKeys(body)).noneMatch(k -> k.toLowerCase().contains("would"));
        assertThat(on).doesNotContain("a policy reason").doesNotContain("words");
    }

    private static JsonNode json(String s) {
        try {
            return JSON.readTree(s.replace('\'', '"'));
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private static Set<String> keys(JsonNode n) {
        Set<String> out = new TreeSet<>();
        n.fieldNames().forEachRemaining(out::add);
        return out;
    }

    private static Set<String> allKeys(JsonNode n) {
        Set<String> out = new TreeSet<>();
        if (n.isObject()) {
            for (Iterator<Map.Entry<String, JsonNode>> it = n.fields(); it.hasNext(); ) {
                Map.Entry<String, JsonNode> e = it.next();
                out.add(e.getKey());
                out.addAll(allKeys(e.getValue()));
            }
        } else if (n.isArray()) {
            n.forEach(c -> out.addAll(allKeys(c)));
        }
        return out;
    }
}
