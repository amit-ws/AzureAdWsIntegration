package com.ws.wsAgenticSecurityGateway.intent.controller;

import com.ws.SharedDevDatabaseTest;
import com.ws.wsAgenticSecurityGateway.agentRegistry.repository.GatewayHumanUserRepository;
import com.ws.wsAgenticSecurityGateway.agentRegistry.service.AgentRegistryService;
import com.ws.wsAgenticSecurityGateway.audit.service.AuditQueryService;
import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.authConfig.service.AuthConfigService;
import com.ws.wsAgenticSecurityGateway.authConfig.service.DelegatingJwtDecoder;
import com.ws.wsAgenticSecurityGateway.intent.capture.PlanReader;
import com.ws.wsAgenticSecurityGateway.intent.IntentProperties;
import com.ws.wsAgenticSecurityGateway.intent.service.ApprovalGuard;
import com.ws.wsAgenticSecurityGateway.intent.service.ApprovalService;
import com.ws.wsAgenticSecurityGateway.intent.service.MyRequestsService;
import com.ws.wsAgenticSecurityGateway.intent.service.HoldService;
import com.ws.wsAgenticSecurityGateway.intent.service.HoldStore;
import com.ws.wsAgenticSecurityGateway.intent.service.PersonTrailService;
import com.ws.wsAgenticSecurityGateway.intent.service.RequestStopService;
import com.ws.wsAgenticSecurityGateway.intent.service.PendingTurnStops;
import com.ws.wsAgenticSecurityGateway.intent.service.TaskStateRegistry;
import com.ws.wsAgenticSecurityGateway.intent.service.TaskStore;
import com.ws.wsAgenticSecurityGateway.orchestration.HopOrchestrator;
import com.ws.wsAgenticSecurityGateway.security.IssuerTenants;
import com.ws.wsAgenticSecurityGateway.security.StsJwtDecoder;
import com.ws.wsAgenticSecurityGateway.security.TokenClassificationService;
import com.ws.wsAgenticSecurityGateway.sts.service.StsRevocationService;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.springframework.test.context.TestPropertySource;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * The approvals API's wiring (intent-authZ MVP, piece 9; M0b step 5): it loads in every state (a waiting card can outlive
 * a switch to Off), and its HTTP replies carry the guard's and the service's answers exactly: the step-up challenge on a
 * 401, Retry-After on a 503, plain-words errors.
 */
class ApprovalWiringTest {

    // ── Which beans exist ──────────────────────────────────────────────────────────────────────────────────

    private final ApplicationContextRunner runner = new ApplicationContextRunner()
            .withUserConfiguration(ApprovalController.class, ApprovalGuard.class, ApprovalService.class)
            .withBean("delegatingJwtDecoder", DelegatingJwtDecoder.class, () -> mock(DelegatingJwtDecoder.class))
            .withBean(StsJwtDecoder.class, () -> mock(StsJwtDecoder.class))
            .withBean(AuthConfigService.class, () -> mock(AuthConfigService.class))
            .withBean(IntentProperties.class, IntentProperties::new)
            .withBean(TokenClassificationService.class, () -> mock(TokenClassificationService.class))
            .withBean(AgentRegistryService.class, () -> mock(AgentRegistryService.class))
            .withBean(StsRevocationService.class, () -> mock(StsRevocationService.class))
            .withBean(IssuerTenants.class, () -> mock(IssuerTenants.class))
            .withBean(HoldStore.class, () -> mock(HoldStore.class))
            .withBean(HoldService.class, () -> mock(HoldService.class))
            .withBean(com.ws.wsAgenticSecurityGateway.intent.service.ToolLabelCatalog.class,
                    () -> mock(com.ws.wsAgenticSecurityGateway.intent.service.ToolLabelCatalog.class))
            .withBean(TaskStore.class, () -> mock(TaskStore.class))
            .withBean(TaskStateRegistry.class, () -> mock(TaskStateRegistry.class))
            .withBean(HopOrchestrator.class, () -> mock(HopOrchestrator.class))
            .withBean(GatewayAuditService.class, () -> mock(GatewayAuditService.class));

    @Test
    @DisplayName("piece 13: the person's task view (and step 24's My requests) loads in every state")
    void taskViewWiring() {
        ApplicationContextRunner tasks = runner.withUserConfiguration(TaskController.class,
                        com.ws.wsAgenticSecurityGateway.intent.service.TaskViewService.class, PersonTrailService.class,
                        RequestStopService.class, PendingTurnStops.class, MyRequestsService.class)
                .withBean(com.ws.wsAgenticSecurityGateway.intent.run.IntentRunRepository.class,
                        () -> mock(com.ws.wsAgenticSecurityGateway.intent.run.IntentRunRepository.class))
                .withBean(com.ws.wsAgenticSecurityGateway.audit.repository.GatewayAuditLogRepository.class,
                        () -> mock(com.ws.wsAgenticSecurityGateway.audit.repository.GatewayAuditLogRepository.class))
                .withBean(com.ws.wsAgenticSecurityGateway.intent.service.IntentFactsService.class,
                        () -> mock(com.ws.wsAgenticSecurityGateway.intent.service.IntentFactsService.class))
                .withBean(AuditQueryService.class, () -> mock(AuditQueryService.class))
                .withBean(GatewayHumanUserRepository.class, () -> mock(GatewayHumanUserRepository.class));
        for (String value : new String[]{null, "off", "true"}) {
            ApplicationContextRunner r = value == null ? tasks
                    : tasks.withPropertyValues("ws.gateway.intent.enabled=" + value);
            r.run(ctx -> assertThat(ctx).as(String.valueOf(value)).hasNotFailed()
                    .hasSingleBean(TaskController.class)
                    .hasSingleBean(com.ws.wsAgenticSecurityGateway.intent.service.TaskViewService.class)
                    .hasSingleBean(PersonTrailService.class)
                    .hasSingleBean(RequestStopService.class)
                    .hasSingleBean(PendingTurnStops.class)
                    .hasSingleBean(MyRequestsService.class));
        }
    }

    @Test
    @DisplayName("piece 13: the task view's replies: the guard's refusal with its challenge, or the view's answer")
    void taskViewReplies() throws Exception {
        com.ws.wsAgenticSecurityGateway.intent.service.TaskViewService view =
                mock(com.ws.wsAgenticSecurityGateway.intent.service.TaskViewService.class);
        MockMvc tasks = MockMvcBuilders.standaloneSetup(new TaskController(guard, view,
                mock(PersonTrailService.class), mock(RequestStopService.class), mock(MyRequestsService.class))).build();
        when(guard.check(any(), eq(false), any())).thenReturn(new ApprovalGuard.Result(null,
                new ApprovalGuard.Refusal(401, "BAD_TOKEN", "Please sign in again.", "Bearer error=\"invalid_token\"",
                        null)));
        tasks.perform(get("/api/tasks/turn/abc")).andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.error").value("Please sign in again."))
                .andExpect(jsonPath("$.signInAgain").value(true))
                .andExpect(header().exists("WWW-Authenticate"));
        verify(view, never()).forTurn(any(), any(), any());

        when(guard.check(any(), eq(false), any())).thenReturn(new ApprovalGuard.Result(person, null));
        when(view.forTurn(eq(person), eq("abc"), any())).thenReturn(reply(404, "error", "This request wasn't found."));
        tasks.perform(get("/api/tasks/turn/abc")).andExpect(status().isNotFound())
                .andExpect(jsonPath("$.error").value("This request wasn't found."));
    }

    @Test
    @DisplayName("the trail read: the guard's refusal with its challenge (nothing read), or the person's own rows")
    void trailReplies() throws Exception {
        com.ws.wsAgenticSecurityGateway.intent.service.TaskViewService view =
                mock(com.ws.wsAgenticSecurityGateway.intent.service.TaskViewService.class);
        PersonTrailService trail = mock(PersonTrailService.class);
        MockMvc tasks = MockMvcBuilders.standaloneSetup(new TaskController(guard, view, trail,
                mock(RequestStopService.class), mock(MyRequestsService.class))).build();
        String trace = "0123456789abcdef0123456789abcdef";

        when(guard.check(any(), eq(false), any())).thenReturn(new ApprovalGuard.Result(null,
                new ApprovalGuard.Refusal(401, "NO_TOKEN", "Sign in to answer approvals.", "Bearer", null)));
        tasks.perform(get("/api/tasks/trace/" + trace)).andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.error").value("Sign in to answer approvals."))
                .andExpect(jsonPath("$.signInAgain").value(true))
                .andExpect(header().exists("WWW-Authenticate"));
        verify(trail, never()).forTrace(any(), any());

        when(guard.check(any(), eq(false), any())).thenReturn(new ApprovalGuard.Result(person, null));
        when(trail.forTrace(person, trace)).thenReturn(reply(200, "rows", List.of(), "pending", 0));
        tasks.perform(get("/api/tasks/trace/" + trace)).andExpect(status().isOk())
                .andExpect(jsonPath("$.rows").isArray())
                .andExpect(jsonPath("$.pending").value(0));
    }

    @Test
    @DisplayName("a person whose account isn't active is told so on every read, with which way for their app to word: "
            + "not a sign-in problem (Step 48)")
    void accountNotActive() throws Exception {
        PersonTrailService trail = mock(PersonTrailService.class);
        com.ws.wsAgenticSecurityGateway.intent.service.TaskViewService view =
                mock(com.ws.wsAgenticSecurityGateway.intent.service.TaskViewService.class);
        MockMvc tasks = MockMvcBuilders.standaloneSetup(new TaskController(guard, view, trail,
                mock(RequestStopService.class), mock(MyRequestsService.class))).build();
        ApprovalGuard.Refusal blocked = new ApprovalGuard.Refusal(403, "NOT_ACTIVE",
                "Your account is blocked by an administrator.", null, person, ApprovalGuard.ACCOUNT_BLOCKED);
        when(guard.check(any(), anyBoolean(), any())).thenReturn(new ApprovalGuard.Result(null, blocked));

        tasks.perform(get("/api/tasks/trace/" + "a".repeat(32))).andExpect(status().isForbidden())
                .andExpect(jsonPath("$.error").value("Your account is blocked by an administrator."))
                .andExpect(jsonPath("$.account").value("blocked"))
                .andExpect(jsonPath("$.signInAgain").doesNotExist());
        tasks.perform(get("/api/tasks/turn/abc")).andExpect(status().isForbidden())
                .andExpect(jsonPath("$.account").value("blocked"));
        mvc.perform(get("/api/approvals")).andExpect(status().isForbidden())
                .andExpect(jsonPath("$.error").value("Your account is blocked by an administrator."))
                .andExpect(jsonPath("$.account").value("blocked"));
        verify(trail, never()).forTrace(any(), any());
        verify(view, never()).forTurn(any(), any(), any());

        when(guard.check(any(), anyBoolean(), any())).thenReturn(new ApprovalGuard.Result(null,
                new ApprovalGuard.Refusal(403, "NOT_A_PERSON", "Not a person's sign-in.", null, null)));
        tasks.perform(get("/api/tasks/trace/" + "a".repeat(32))).andExpect(status().isForbidden())
                .andExpect(jsonPath("$.account").doesNotExist());
    }

    @Test
    @DisplayName("the approvals controller, guard and service load in every state, so a switch needs no restart")
    void apiLoadsInEveryState() {
        runner.run(ctx -> assertThat(ctx).as("unset").hasNotFailed().hasSingleBean(ApprovalController.class)
                .hasSingleBean(ApprovalGuard.class).hasSingleBean(ApprovalService.class));
        for (String value : new String[]{"true", "false", "on", "off"}) {
            runner.withPropertyValues("ws.gateway.intent.enabled=" + value).run(ctx -> assertThat(ctx).as(value)
                    .hasNotFailed().hasSingleBean(ApprovalController.class).hasSingleBean(ApprovalGuard.class)
                    .hasSingleBean(ApprovalService.class));
        }
    }

    // ── The HTTP replies (intent on) ───────────────────────────────────────────────────────────────────────

    private final ApprovalGuard guard = mock(ApprovalGuard.class);
    private final ApprovalService service = mock(ApprovalService.class);
    private final MockMvc mvc = MockMvcBuilders.standaloneSetup(new ApprovalController(guard, service)).build();
    private final ApprovalGuard.Person person = new ApprovalGuard.Person("sub", "iss", "t", "amit", null);

    private static ApprovalService.Reply reply(int status, Object... kv) {
        Map<String, Object> body = new LinkedHashMap<>();
        for (int i = 0; i < kv.length; i += 2) {
            body.put((String) kv[i], kv[i + 1]);
        }
        return new ApprovalService.Reply(status, body, status == 503 ? 5 : null);
    }

    @Test
    @DisplayName("a refused sign-in: its status, the step-up challenge, and 'sign in again' on a 401; recorded for answers")
    void refusedSignIn() throws Exception {
        ApprovalGuard.Refusal stale = new ApprovalGuard.Refusal(401, "STALE_SIGN_IN", "Please sign in again.",
                "Bearer error=\"insufficient_user_authentication\", max_age=\"300\"", person);
        when(guard.check(any(), eq(true), any())).thenReturn(new ApprovalGuard.Result(null, stale));
        mvc.perform(post("/api/approvals/abc/approve").contentType(MediaType.APPLICATION_JSON).content("{}"))
                .andExpect(status().isUnauthorized())
                .andExpect(header().string("WWW-Authenticate",
                        "Bearer error=\"insufficient_user_authentication\", max_age=\"300\""))
                .andExpect(jsonPath("$.error").value("Please sign in again."))
                .andExpect(jsonPath("$.signInAgain").value(true));
        verify(service).recordRefusedSignIn(stale, "APPROVE", "abc");
        verify(service, never()).approve(any(), any(), any(), any(), any(), any(), any(), any());

        ApprovalGuard.Refusal header = new ApprovalGuard.Refusal(400, "TENANT_HEADER", "No tenant header.", null, null);
        when(guard.check(any(), eq(false), any())).thenReturn(new ApprovalGuard.Result(null, header));
        mvc.perform(get("/api/approvals")).andExpect(status().isBadRequest())
                .andExpect(header().doesNotExist("WWW-Authenticate"))
                .andExpect(jsonPath("$.signInAgain").doesNotExist());
        verify(service, never()).list(any(), any());
    }

    @Test
    @DisplayName("every route reaches its answer with the guard's person; only Approve needs a recent sign-in")
    void routes() throws Exception {
        when(guard.check(any(), anyBoolean(), any())).thenReturn(new ApprovalGuard.Result(person, null));
        when(service.list(eq(person), any())).thenReturn(reply(200, "approvals", List.of()));
        when(service.status(eq(person), eq("h1"), any())).thenReturn(reply(200, "status", "waiting"));
        when(service.approve(eq(person), eq("h1"), eq("10"), eq(List.of()), isNull(), isNull(), isNull(), any()))
                .thenReturn(reply(200, "outcome", "done"));
        when(service.decline(eq(person), eq("h1"), isNull(), any())).thenReturn(reply(200, "outcome", "declined"));
        when(service.continueRequest(eq(person), eq("h1"), isNull(), any())).thenReturn(reply(503, "error", "busy",
                "tryAgain", true));
        when(service.stop(eq(person), eq("h1"), any())).thenReturn(reply(409, "error", "Use Decline for this one."));

        mvc.perform(get("/api/approvals")).andExpect(status().isOk()).andExpect(jsonPath("$.approvals").isArray());
        mvc.perform(get("/api/approvals/h1")).andExpect(jsonPath("$.status").value("waiting"));
        mvc.perform(post("/api/approvals/h1/approve").contentType(MediaType.APPLICATION_JSON)
                .content("{\"retyped\":\"10\"}")).andExpect(jsonPath("$.outcome").value("done"));
        mvc.perform(post("/api/approvals/h1/reject").contentType(MediaType.APPLICATION_JSON).content("{}"))
                .andExpect(jsonPath("$.outcome").value("declined"));
        mvc.perform(post("/api/approvals/h1/continue").contentType(MediaType.APPLICATION_JSON).content("{}"))
                .andExpect(status().isServiceUnavailable()).andExpect(header().string("Retry-After", "5"));
        mvc.perform(post("/api/approvals/h1/stop")).andExpect(status().isConflict())
                .andExpect(jsonPath("$.error").value("Use Decline for this one."));

        verify(guard, org.mockito.Mockito.times(5)).check(any(), eq(false), any());
        verify(guard, org.mockito.Mockito.times(1)).check(any(), eq(true), any());
    }

    @Test
    @DisplayName("engine plan step 14: with a sign-in too old to approve, Decline, Continue and Stop still answer in "
            + "one click, and Approve asks to sign in again")
    void sayingNoNeedsNoNewSignIn() throws Exception {
        ApprovalGuard.Refusal stale = new ApprovalGuard.Refusal(401, "STALE_SIGN_IN",
                "Please sign in again to approve.",
                "Bearer error=\"insufficient_user_authentication\", max_age=\"300\"", person);
        when(guard.check(any(), eq(true), any())).thenReturn(new ApprovalGuard.Result(null, stale));
        when(guard.check(any(), eq(false), any())).thenReturn(new ApprovalGuard.Result(person, null));
        when(service.decline(eq(person), eq("h1"), isNull(), any())).thenReturn(reply(200, "outcome", "declined"));
        when(service.continueRequest(eq(person), eq("h2"), isNull(), any())).thenReturn(reply(200, "outcome",
                "continued"));
        when(service.stop(eq(person), eq("h2"), any())).thenReturn(reply(200, "outcome", "stopped"));

        mvc.perform(post("/api/approvals/h1/reject").contentType(MediaType.APPLICATION_JSON).content("{}"))
                .andExpect(status().isOk()).andExpect(jsonPath("$.outcome").value("declined"));
        mvc.perform(post("/api/approvals/h2/continue").contentType(MediaType.APPLICATION_JSON).content("{}"))
                .andExpect(status().isOk()).andExpect(jsonPath("$.outcome").value("continued"));
        mvc.perform(post("/api/approvals/h2/stop")).andExpect(status().isOk())
                .andExpect(jsonPath("$.outcome").value("stopped"));
        mvc.perform(post("/api/approvals/h1/approve").contentType(MediaType.APPLICATION_JSON).content("{}"))
                .andExpect(status().isUnauthorized()).andExpect(jsonPath("$.signInAgain").value(true))
                .andExpect(header().string("WWW-Authenticate",
                        "Bearer error=\"insufficient_user_authentication\", max_age=\"300\""));

        verify(service, never()).approve(any(), any(), any(), any(), any(), any(), any(), any());
        verify(service).recordRefusedSignIn(stale, "APPROVE", "h1");
        verify(service, never()).recordRefusedSignIn(any(), eq("REJECT"), any());
    }

    @Test
    @DisplayName("a re-typed value that isn't text is a bad request, and nothing is answered")
    void retypedMustBeText() throws Exception {
        when(guard.check(any(), anyBoolean(), any())).thenReturn(new ApprovalGuard.Result(person, null));
        mvc.perform(post("/api/approvals/h1/approve").contentType(MediaType.APPLICATION_JSON)
                .content("{\"retyped\":10}")).andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error").value("The re-typed value must be text."));
        verify(service, never()).approve(any(), any(), any(), any(), any(), any(), any(), any());
    }

    @Test
    @DisplayName("build order step 87: the values typed in a handover card's boxes reach the answer in their order; "
            + "anything but a short list of short text is a bad request, and nothing is answered")
    void retypedValuesMustBeShortText() throws Exception {
        when(guard.check(any(), anyBoolean(), any())).thenReturn(new ApprovalGuard.Result(person, null));
        when(service.approve(eq(person), eq("h1"), isNull(), eq(List.of("EUR 1500", "GB82 WEST")), isNull(), isNull(),
                isNull(), any()))
                .thenReturn(reply(200, "outcome", "done"));
        mvc.perform(post("/api/approvals/h1/approve").contentType(MediaType.APPLICATION_JSON)
                .content("{\"retypedValues\":[\"EUR 1500\",\"GB82 WEST\"]}"))
                .andExpect(status().isOk()).andExpect(jsonPath("$.outcome").value("done"));
        for (String bad : List.of("{\"retypedValues\":\"EUR 1500\"}", "{\"retypedValues\":[1500]}",
                "{\"retypedValues\":[null]}", "{\"retypedValues\":{\"a\":\"b\"}}",
                "{\"retypedValues\":[" + String.join(",", java.util.Collections.nCopies(9, "\"x\"")) + "]}",
                "{\"retypedValues\":[\"" + "x".repeat(257) + "\"]}")) {
            mvc.perform(post("/api/approvals/h2/approve").contentType(MediaType.APPLICATION_JSON).content(bad))
                    .andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$.error").value(ApprovalController.VALUES_NOT_TEXT));
        }
        verify(service, never()).approve(any(), eq("h2"), any(), any(), any(), any(), any(), any());
    }

    @Test
    @DisplayName("build order step 88: the reply to another agent that stopped partway reaches the answer as typed; a "
            + "reply that isn't text is a bad request, and nothing is answered")
    void replyReachesTheAnswer() throws Exception {
        when(guard.check(any(), anyBoolean(), any())).thenReturn(new ApprovalGuard.Result(person, null));
        when(service.approve(eq(person), eq("h1"), isNull(), eq(List.of()), eq("The 2024 annual report, please."),
                isNull(), isNull(), any())).thenReturn(reply(200, "outcome", "done"));
        mvc.perform(post("/api/approvals/h1/approve").contentType(MediaType.APPLICATION_JSON)
                .content("{\"reply\":\"The 2024 annual report, please.\"}"))
                .andExpect(status().isOk()).andExpect(jsonPath("$.outcome").value("done"));
        for (String bad : List.of("{\"reply\":10}", "{\"reply\":[\"a\"]}", "{\"reply\":{\"a\":\"b\"}}")) {
            mvc.perform(post("/api/approvals/h2/approve").contentType(MediaType.APPLICATION_JSON).content(bad))
                    .andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$.error").value(ApprovalController.REPLY_NOT_TEXT));
        }
        verify(service, never()).approve(any(), eq("h2"), any(), any(), any(), any(), any(), any());
    }

    @Test
    @DisplayName("build order step 113: which one the person means reaches Approve and Decline as picked; on Approve "
            + "anything but text is a bad request and nothing is answered, on Decline it is a plain no")
    void pickReachesTheAnswer() throws Exception {
        when(guard.check(any(), anyBoolean(), any())).thenReturn(new ApprovalGuard.Result(person, null));
        when(service.approve(eq(person), eq("h1"), isNull(), eq(List.of()), isNull(), eq("ORD-55120"), isNull(), any()))
                .thenReturn(reply(200, "outcome", "done"));
        mvc.perform(post("/api/approvals/h1/approve").contentType(MediaType.APPLICATION_JSON)
                .content("{\"picked\":\"ORD-55120\"}"))
                .andExpect(status().isOk()).andExpect(jsonPath("$.outcome").value("done"));
        when(service.decline(eq(person), eq("h1"), eq("ORD-55121"), any())).thenReturn(reply(200, "outcome",
                "picked_other"));
        mvc.perform(post("/api/approvals/h1/reject").contentType(MediaType.APPLICATION_JSON)
                .content("{\"picked\":\"ORD-55121\"}"))
                .andExpect(status().isOk()).andExpect(jsonPath("$.outcome").value("picked_other"));
        when(service.decline(eq(person), eq("h2"), isNull(), any())).thenReturn(reply(200, "outcome", "declined"));
        for (String bad : List.of("{\"picked\":55121}", "{\"picked\":[\"ORD-55121\"]}", "{\"picked\":{\"a\":\"b\"}}")) {
            mvc.perform(post("/api/approvals/h2/approve").contentType(MediaType.APPLICATION_JSON).content(bad))
                    .andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$.error").value(ApprovalController.PICK_NOT_TEXT));
            mvc.perform(post("/api/approvals/h2/reject").contentType(MediaType.APPLICATION_JSON).content(bad))
                    .andExpect(status().isOk()).andExpect(jsonPath("$.outcome").value("declined"));
        }
        mvc.perform(post("/api/approvals/h2/reject")).andExpect(status().isOk())
                .andExpect(jsonPath("$.outcome").value("declined"));
        verify(service, never()).approve(any(), eq("h2"), any(), any(), any(), any(), any(), any());
    }

    @Test
    @DisplayName("build order step 114: what the person filled in on a plan reaches Approve as typed, step by step; "
            + "another shape, or text no box takes, is a bad request and nothing is answered")
    void planReachesTheAnswer() throws Exception {
        when(guard.check(any(), anyBoolean(), any())).thenReturn(new ApprovalGuard.Result(person, null));
        when(service.approve(eq(person), eq("h1"), isNull(), eq(List.of()), isNull(), isNull(), eq(List.of(
                new PlanReader.Given(true, List.of("ORD-55121")), new PlanReader.Given(true, List.of(" PAY-90314 ", "")),
                new PlanReader.Given(false, List.of()))), any())).thenReturn(reply(200, "outcome", "confirmed"));
        mvc.perform(post("/api/approvals/h1/approve").contentType(MediaType.APPLICATION_JSON).content(
                "{\"plan\":[{\"keep\":true,\"values\":[\"ORD-55121\"]},"
                        + "{\"keep\":true,\"values\":[\" PAY-90314 \",\"\"]},{\"keep\":false}]}"))
                .andExpect(status().isOk()).andExpect(jsonPath("$.outcome").value("confirmed"));
        String step = "{\"keep\":true,\"values\":[\"x\"]}";
        for (String bad : List.of("\"yes\"", "{}", "[]", "[1]", "[" + step + "," + step + "," + step + "," + step + "]",
                "[{\"values\":[\"x\"]}]", "[{\"keep\":\"true\",\"values\":[\"x\"]}]",
                "[{\"keep\":true,\"values\":\"x\"}]", "[{\"keep\":true,\"values\":[1]}]",
                "[{\"keep\":true,\"values\":[null]}]", "[{\"keep\":true,\"values\":[\""
                        + "x".repeat(PlanReader.MOST_TYPED + 1) + "\"]}]",
                "[{\"keep\":true,\"values\":[" + String.join(",", java.util.Collections.nCopies(
                        ApprovalController.MAX_PLAN_BOXES + 1, "\"x\"")) + "]}]")) {
            mvc.perform(post("/api/approvals/h2/approve").contentType(MediaType.APPLICATION_JSON)
                    .content("{\"plan\":" + bad + "}")).andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$.error").value(ApprovalController.PLAN_NOT_TEXT));
        }
        verify(service, never()).approve(any(), eq("h2"), any(), any(), any(), any(), any(), any());
        // Not now, Continue and Stop never read it.
        when(service.decline(eq(person), eq("h3"), isNull(), any())).thenReturn(reply(200, "outcome", "declined"));
        mvc.perform(post("/api/approvals/h3/reject").contentType(MediaType.APPLICATION_JSON)
                .content("{\"plan\":\"anything\"}")).andExpect(status().isOk());
    }

    @Test
    @DisplayName("bad JSON and unexpected errors answer in plain words, never with an exception's own text")
    void plainErrors() throws Exception {
        when(guard.check(any(), anyBoolean(), any())).thenReturn(new ApprovalGuard.Result(person, null));
        mvc.perform(post("/api/approvals/h1/approve").contentType(MediaType.APPLICATION_JSON).content("{not json"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error").value("The request body isn't valid JSON."));
        when(service.list(any(), any())).thenThrow(new IllegalStateException("internal detail jdbc:postgresql"));
        String body = mvc.perform(get("/api/approvals")).andExpect(status().isInternalServerError())
                .andExpect(jsonPath("$.error").value("Something went wrong on the gateway. Refresh to see where this "
                        + "stands.")).andReturn().getResponse().getContentAsString();
        assertThat(body).doesNotContain("internal detail").doesNotContain("postgresql");
    }

    // ── The running application with intent off ───────────────────────────────────────────────────────────

    @Nested
    @SharedDevDatabaseTest
    @AutoConfigureMockMvc
    @TestPropertySource(properties = "ws.gateway.intent.starting-mode=off")
    class IntentOff {

        @Autowired
        private MockMvc app;

        @Test
        @DisplayName("intent off, in the running application: the person's routes are there and ask for their "
                + "sign-in, so waiting cards stay answerable after a switch to Off and the console reads one answer")
        void mappedAndAsksForASignIn() throws Exception {
            app.perform(get("/api/approvals")).andExpect(status().isUnauthorized())
                    .andExpect(jsonPath("$.signInAgain").value(true));
            app.perform(post("/api/approvals/" + java.util.UUID.randomUUID() + "/stop"))
                    .andExpect(status().isUnauthorized());
            // The task reads load in every state too: Off answers them as On does, never with a missing route.
            app.perform(get("/api/tasks/turn/" + java.util.UUID.randomUUID())).andExpect(status().isUnauthorized())
                    .andExpect(jsonPath("$.signInAgain").value(true));
            app.perform(get("/api/tasks/trace/" + "a".repeat(32))).andExpect(status().isUnauthorized())
                    .andExpect(jsonPath("$.signInAgain").value(true));
        }
    }
}
