package com.ws.wsAgenticSecurityGateway.security.admin;

import com.nimbusds.jwt.JWTClaimsSet;
import com.ws.wsAgenticSecurityGateway.agentRegistry.repository.GatewayHumanUserRepository;
import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.authConfig.repository.GatewayAuthConfigRepository;
import com.ws.wsAgenticSecurityGateway.common.context.TenantContext;
import com.ws.wsAgenticSecurityGateway.common.interceptor.TenantInterceptor;
import com.ws.wsAgenticSecurityGateway.intent.controller.IntentModeController;
import com.ws.wsAgenticSecurityGateway.intent.mode.IntentMode;
import com.ws.wsAgenticSecurityGateway.intent.mode.IntentModeService;
import com.ws.wsAgenticSecurityGateway.intent.mode.StepMode;
import com.ws.wsAgenticSecurityGateway.intent.mode.ModeView;
import com.ws.wsAgenticSecurityGateway.intent.service.IntentRuleSet;
import com.ws.wsAgenticSecurityGateway.security.ClientAddress;
import com.ws.wsAgenticSecurityGateway.security.CorsConfig;
import com.ws.wsAgenticSecurityGateway.security.IssuerTenants;
import com.ws.wsAgenticSecurityGateway.sts.service.StsRevocationService;
import jakarta.servlet.Filter;
import jakarta.servlet.http.HttpServletRequest;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Import;
import org.springframework.core.env.Environment;
import org.springframework.core.env.MapPropertySource;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockServletContext;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.context.support.AnnotationConfigWebApplicationContext;
import org.springframework.web.servlet.config.annotation.EnableWebMvc;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.inOrder;
import static org.hamcrest.Matchers.nullValue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.options;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * The admin sign-in in the real Spring Security and MVC chain (M0b, step 8): the intent setting's routes, sign-in
 * settings changes, and since build order steps 3 and 4 the policy, tool server, direct tool run, agent, identity,
 * people, signing key and access map routes need a gateway admin of the request's tenant with an active account; changes
 * need a recent sign-in; only the dashboard's address may call them from a browser; the first sign-in setup may be
 * made from this machine only while no sign-in is set up; refusals are counted, not written one by one.
 */
class AdminChainMvcTest {

    private static final String DASHBOARD = "http://localhost:8899";
    private static final String OLD_DASHBOARD = "http://localhost:3010";
    private static final String MODE = "/api/admin/intent/mode";

    @Configuration
    @EnableWebMvc
    @EnableWebSecurity
    @Import({AdminSecurityConfig.class, CorsConfig.class, TenantInterceptor.class, IntentModeController.class,
            com.ws.wsAgenticSecurityGateway.intent.report.RunReportController.class, Probe.class})
    static class Chain {
        @Bean
        AdminProperties adminProperties() {
            return new AdminProperties();
        }

        @Bean
        IssuerTenants issuerTenants() {
            IssuerTenants issuers = mock(IssuerTenants.class);
            when(issuers.tenantOf(TestTokens.ISSUER)).thenReturn(TestTokens.TENANT);
            return issuers;
        }

        @Bean
        GatewayHumanUserRepository people() {
            return mock(GatewayHumanUserRepository.class);
        }

        @Bean
        GatewayAuthConfigRepository authConfigs() {
            return mock(GatewayAuthConfigRepository.class);
        }

        @Bean
        AdminBootstrap adminBootstrap(GatewayAuthConfigRepository repository, AdminProperties properties,
                                      Environment env) {
            return new AdminBootstrap(repository, properties, env.getProperty("ws.gateway.auth.mode", "none"));
        }

        /**
         * The gateway's rule for forwarded addresses, with this machine listed as a proxy, as a deployment whose proxy
         * runs on the same machine would list it (out of the box no proxy is listed).
         */
        @Bean
        ClientAddress clientAddress() {
            return ClientAddress.loopbackOnly();
        }

        @Bean
        GatewayAuditService gatewayAuditService() {
            return mock(GatewayAuditService.class);
        }

        @Bean
        AdminRefusalRecorder adminRefusalRecorder(GatewayAuditService audit) {
            return new AdminRefusalRecorder(audit);
        }

        @Bean
        MachineSignInRecord machineSignInRecord(GatewayAuditService audit, ClientAddress clientAddress) {
            return new MachineSignInRecord(audit, clientAddress);
        }

        @Bean
        StsRevocationService revocations() {
            return mock(StsRevocationService.class);
        }

        @Bean
        AdminJwtDecoder adminJwtDecoder(AdminProperties properties, IssuerTenants issuers,
                                        StsRevocationService revocations) {
            return new AdminJwtDecoder(properties, issuers, issuer -> TestTokens.verifier(TestTokens.KEY),
                    revocations, Clock.systemUTC());
        }

        @Bean
        IntentModeService intentModeService() {
            IntentModeService modes = mock(IntentModeService.class);
            when(modes.current(TestTokens.TENANT)).thenReturn(new ModeView(TestTokens.TENANT, "watch", 3L,
                    Instant.parse("2026-12-13T00:00:00Z"), "gw-admin", "trying it", true, List.of()));
            when(modes.modeFor(TestTokens.TENANT)).thenReturn(new StepMode(TestTokens.TENANT, IntentMode.WATCH, 3L,
                    StepMode.Source.STORED));
            return modes;
        }

        @Bean
        com.ws.wsAgenticSecurityGateway.intent.report.CardCounts cardCounts() {
            return mock(com.ws.wsAgenticSecurityGateway.intent.report.CardCounts.class);
        }

        @Bean
        com.ws.wsAgenticSecurityGateway.intent.report.RunReportService runReportService() {
            return mock(com.ws.wsAgenticSecurityGateway.intent.report.RunReportService.class);
        }

        /** Build order step 57: saved files are signed; here with a stand-in key and no record chain yet. */
        @Bean
        com.ws.wsAgenticSecurityGateway.intent.report.SignedReportFiles signedReportFiles() {
            var keys = mock(com.ws.wsAgenticSecurityGateway.audit.evidence.EvidenceKeyService.class);
            when(keys.sign(any(), any(), any())).thenReturn(
                    new com.ws.wsAgenticSecurityGateway.audit.evidence.EvidenceKeyService.Signed(
                            new com.ws.wsAgenticSecurityGateway.audit.evidence.EvidenceKeyService.Signature("ES256",
                                    "ek-test", "e30..c2ln"), false));
            var chain = mock(com.ws.wsAgenticSecurityGateway.audit.service.RecordChain.class);
            when(chain.lastLink(any())).thenReturn(java.util.Optional.empty());
            return new com.ws.wsAgenticSecurityGateway.intent.report.SignedReportFiles(keys, chain);
        }

        @Bean
        IntentRuleSet intentRuleSet() {
            IntentRuleSet rules = mock(IntentRuleSet.class);
            when(rules.listedRows(TestTokens.TENANT, IntentMode.WATCH)).thenReturn(List.of(new IntentRuleSet.ListedRule(
                    "intent-off-task", "Outside the request", "Blocks a call outside the request.", "Blocks",
                    "Watched, not enforced")));
            return rules;
        }
    }

    /** Stands in for the guarded routes: answers with who the gateway took the caller to be, and the tenant. */
    @RestController
    static class Probe {
        private static Map<String, Object> seen(HttpServletRequest request) {
            AdminActor actor = AdminActor.of(request);
            Map<String, Object> body = new HashMap<>();
            body.put("actor", actor == null ? null : actor.recordedName());
            body.put("tenant", TenantContext.get());
            return body;
        }

        @PostMapping("/api/admin/auth-config/probe")
        Map<String, Object> authConfigPost(HttpServletRequest request) {
            return seen(request);
        }

        @DeleteMapping("/api/admin/auth-config/probe")
        Map<String, Object> authConfigDelete(HttpServletRequest request) {
            return seen(request);
        }

        @GetMapping("/api/admin/auth-config/probe")
        Map<String, Object> authConfigGet(HttpServletRequest request) {
            return seen(request);
        }

        @PutMapping("/api/admin/intent/probe")
        Map<String, Object> intentPut(HttpServletRequest request) {
            return seen(request);
        }

        @PostMapping("/api/admin/human-users/{id}/block")
        Map<String, Object> block(@PathVariable String id, HttpServletRequest request) {
            return seen(request);
        }

        @GetMapping("/api/admin/human-users")
        Map<String, Object> people(HttpServletRequest request) {
            return seen(request);
        }

        // What decides who may do what (build order step 3): every call needs a gateway admin, reads included.
        @PostMapping("/api/admin/policies")
        Map<String, Object> policyAdd(HttpServletRequest request) {
            return seen(request);
        }

        @GetMapping("/api/admin/policies")
        Map<String, Object> policies(HttpServletRequest request) {
            return seen(request);
        }

        @PostMapping("/api/admin/policies/validate")
        Map<String, Object> policyValidate(HttpServletRequest request) {
            return seen(request);
        }

        @PostMapping("/api/admin/policies/chat")
        Map<String, Object> policyChat(HttpServletRequest request) {
            return seen(request);
        }

        @PostMapping("/api/admin/policies/chat/save")
        Map<String, Object> policyChatSave(HttpServletRequest request) {
            return seen(request);
        }

        @PostMapping("/api/admin/intent/setup/drafts/{id}/check")
        Map<String, Object> draftCheck(@PathVariable String id, HttpServletRequest request) {
            return seen(request);
        }

        @PostMapping({"/api/admin/intent/runs/{id}/end", "/api/admin/intent/approvals/{id}/end-request",
                "/api/admin/intent/approvals/{id}/withdraw", "/api/admin/intent/setup/marks/{id}/remove",
                "/api/admin/intent/setup/relations/marks/{id}/remove"})
        Map<String, Object> intervene(HttpServletRequest request) {
            return seen(request);
        }

        @PostMapping("/api/admin/intent/setup/drafts/{id}/approve")
        Map<String, Object> draftApprove(@PathVariable String id, HttpServletRequest request) {
            return seen(request);
        }

        @PostMapping("/api/admin/intent/setup/marks")
        Map<String, Object> askMark(HttpServletRequest request) {
            return seen(request);
        }

        @GetMapping("/api/admin/custom-attributes")
        Map<String, Object> attributes(HttpServletRequest request) {
            return seen(request);
        }

        @PostMapping("/api/admin/custom-attributes")
        Map<String, Object> attributeAdd(HttpServletRequest request) {
            return seen(request);
        }

        @GetMapping("/api/admin/capability-profiles")
        Map<String, Object> profiles(HttpServletRequest request) {
            return seen(request);
        }

        @PutMapping("/api/admin/capability-profiles/{id}")
        Map<String, Object> profileUpdate(@PathVariable String id, HttpServletRequest request) {
            return seen(request);
        }

        // Routes the demo tools also call (build order step 2): the records stay open without a sign-in until step 5;
        // tool servers and agents need the admin since step 4.

        @GetMapping("/api/admin/audit/logs")
        Map<String, Object> records(HttpServletRequest request) {
            return seen(request);
        }

        @PostMapping("/api/admin/mcp-servers/{name}/reconnect")
        Map<String, Object> reconnect(@PathVariable String name, HttpServletRequest request) {
            return seen(request);
        }

        @DeleteMapping("/api/admin/agents/{id}")
        Map<String, Object> agentRemove(@PathVariable String id, HttpServletRequest request) {
            return seen(request);
        }

        // What connects and runs things, and who they are (build order step 4): every call needs a gateway admin.

        @GetMapping("/api/admin/mcp-servers")
        Map<String, Object> servers(HttpServletRequest request) {
            return seen(request);
        }

        @PostMapping("/api/admin/mcp-servers")
        Map<String, Object> serverAdd(HttpServletRequest request) {
            return seen(request);
        }

        @PostMapping("/api/admin/mcp-servers/test")
        Map<String, Object> formTest(HttpServletRequest request) {
            return seen(request);
        }

        @PostMapping("/api/admin/mcp-servers/{name}/test")
        Map<String, Object> savedTest(@PathVariable String name, HttpServletRequest request) {
            return seen(request);
        }

        @PostMapping("/api/admin/mcp-servers/{name}/connect")
        Map<String, Object> connect(@PathVariable String name, HttpServletRequest request) {
            return seen(request);
        }

        @GetMapping("/api/mcp/servers")
        Map<String, Object> directServers(HttpServletRequest request) {
            return seen(request);
        }

        @PostMapping("/api/mcp/servers/{server}/tools/{tool}")
        Map<String, Object> directRun(@PathVariable String server, @PathVariable String tool,
                                      HttpServletRequest request) {
            return seen(request);
        }

        @GetMapping("/api/admin/agents")
        Map<String, Object> agents(HttpServletRequest request) {
            return seen(request);
        }

        @PostMapping("/api/admin/agents/{id}/approve")
        Map<String, Object> agentApprove(@PathVariable String id, HttpServletRequest request) {
            return seen(request);
        }

        @GetMapping("/api/admin/a2a/agents")
        Map<String, Object> a2aAgents(HttpServletRequest request) {
            return seen(request);
        }

        // Check again (step 40): reads a server's lists or an agent's card now; anything changed goes to review.

        @PostMapping("/api/admin/a2a/agents/{name}/check")
        Map<String, Object> agentCheck(@PathVariable String name, HttpServletRequest request) {
            return seen(request);
        }

        @PostMapping("/api/admin/mcp-servers/{name}/check")
        Map<String, Object> serverCheck(@PathVariable String name, HttpServletRequest request) {
            return seen(request);
        }

        // Trying two values with a door's kind of value (step 61): reads the door's config pack, changes nothing.

        @PostMapping("/api/admin/intent/doors/{doorId}/pack/kinds/{key}/match")
        Map<String, Object> kindMatch(@PathVariable String doorId, @PathVariable String key,
                                      HttpServletRequest request) {
            return seen(request);
        }

        // Measuring a door's request form (step 77): reads its examples with the reader, changes nothing.

        @PostMapping("/api/admin/intent/doors/{doorId}/capture-form/measure")
        Map<String, Object> formMeasure(@PathVariable String doorId, HttpServletRequest request) {
            return seen(request);
        }

        @GetMapping("/api/admin/nhis")
        Map<String, Object> identities(HttpServletRequest request) {
            return seen(request);
        }

        @GetMapping("/api/admin/sts/keys")
        Map<String, Object> signingKeys(HttpServletRequest request) {
            return seen(request);
        }

        @PostMapping("/api/admin/sts/keys/rotate")
        Map<String, Object> rotate(HttpServletRequest request) {
            return seen(request);
        }

        @GetMapping("/api/admin/keys")
        Map<String, Object> encryptionKeys(HttpServletRequest request) {
            return seen(request);
        }

        @PostMapping("/api/admin/keys/rotate")
        Map<String, Object> rotateEncryptionKey(HttpServletRequest request) {
            return seen(request);
        }

        @GetMapping("/api/admin/access-graph")
        Map<String, Object> accessGraph(HttpServletRequest request) {
            return seen(request);
        }

        @GetMapping("/api/admin/dashboard/in-flight")
        Map<String, Object> inFlight(HttpServletRequest request) {
            return seen(request);
        }

        @GetMapping("/api/admin/dashboard/summary")
        Map<String, Object> summary(HttpServletRequest request) {
            return seen(request);
        }
    }

    private AnnotationConfigWebApplicationContext ctx;

    private MockMvc mvc() {
        return mvc(Map.of());
    }

    private MockMvc mvc(Map<String, Object> properties) {
        ctx = new AnnotationConfigWebApplicationContext();
        ctx.setServletContext(new MockServletContext());
        if (!properties.isEmpty()) {
            ctx.getEnvironment().getPropertySources().addFirst(new MapPropertySource("test", properties));
        }
        ctx.register(Chain.class);
        ctx.refresh();
        // Starting up hands the card counts to the report service's stand-in (step 115); only what a call does counts.
        org.mockito.Mockito.clearInvocations(reports());
        // the gateway's security filter, as the servlet container registers it
        // (the dashboard asks for JSON; a bare MVC setup would otherwise answer in XML first, unlike Spring Boot's)
        return MockMvcBuilders.webAppContextSetup(ctx)
                .defaultRequest(get("/").accept(MediaType.APPLICATION_JSON))
                .addFilters(ctx.getBean("springSecurityFilterChain", Filter.class)).build();
    }

    @AfterEach
    void close() {
        if (ctx != null) {
            ctx.close();
        }
    }

    private <T> T bean(Class<T> type) {
        return ctx.getBean(type);
    }

    private static String admin() {
        return TestTokens.sign(TestTokens.admin(Instant.now()));
    }

    private static String token(JWTClaimsSet.Builder claims) {
        return TestTokens.sign(claims);
    }

    private static MockHttpServletRequestBuilder bearer(MockHttpServletRequestBuilder request, String token) {
        return request.header("Authorization", "Bearer " + token);
    }

    private static MockHttpServletRequestBuilder from(MockHttpServletRequestBuilder request, String address) {
        return request.with(r -> {
            r.setRemoteAddr(address);
            return r;
        });
    }

    // ---- changing the setting (step 9)

    private static final String WHY = "switching on after the trial";
    private static final String GOOD = "{\"state\":\"on\",\"reason\":\"" + WHY + "\"}";

    private static MockHttpServletRequestBuilder change(String body, String ifMatch) {
        MockHttpServletRequestBuilder request = put(MODE).contentType(MediaType.APPLICATION_JSON).content(body);
        return ifMatch == null ? request : request.header("If-Match", ifMatch);
    }

    private static ModeView setting(String state, long version) {
        return new ModeView(TestTokens.TENANT, state, version, Instant.parse("2026-12-13T05:00:00Z"), "gw-admin", WHY,
                true, List.of());
    }

    @Test
    @DisplayName("a change must name the version it was made from, exactly as the read gave it; otherwise 428, and "
            + "the setting isn't asked")
    void changeNeedsTheVersionRead() throws Exception {
        MockMvc mvc = mvc();
        for (String ifMatch : new String[]{null, "", "*", "W/\"v3\"", "v3", "\"3\"", "\"v3\", \"v4\"", "\"v-1\"",
                "\"v1234567890123456789\""}) {
            mvc.perform(bearer(change(GOOD, ifMatch), admin()))
                    .andExpect(status().is(428))
                    .andExpect(header().string("Cache-Control", "no-store"))
                    .andExpect(jsonPath("$.error").value("Reload the setting before changing it."));
        }
        verify(bean(IntentModeService.class), never())
                .change(any(), any(), anyLong(), any(), any(), any(), any());
    }

    @Test
    @DisplayName("a change is made as the signed-in admin, in their tenant, with the request's id; the answer is the new "
            + "setting with its version, readable from the dashboard")
    void changeMade() throws Exception {
        MockMvc mvc = mvc();
        when(bean(IntentModeService.class).change(eq(TestTokens.TENANT), eq(IntentMode.ON), eq(3L), eq(WHY),
                eq(TestTokens.SUB), eq("gw-admin"), eq("req-123")))
                .thenReturn(new IntentModeService.Changed(setting("on", 4L)));
        mvc.perform(bearer(change(GOOD, " \"v3\" "), admin()).header("X-Request-Id", "req-123")
                        .header("Origin", DASHBOARD))
                .andExpect(status().isOk())
                .andExpect(header().string("ETag", "\"v4\""))
                .andExpect(header().string("Cache-Control", "no-store"))
                .andExpect(header().string("Access-Control-Allow-Origin", DASHBOARD))
                .andExpect(header().string("Access-Control-Expose-Headers", containsString("ETag")))
                .andExpect(jsonPath("$.state").value("on"))
                .andExpect(jsonPath("$.version").value(4));
    }

    @Test
    @DisplayName("a request id that isn't a short plain token is replaced with a new one; \"watch_only\" means Watch only")
    void requestIdReplaced() throws Exception {
        MockMvc mvc = mvc();
        IntentModeService modes = bean(IntentModeService.class);
        when(modes.change(any(), any(), anyLong(), any(), any(), any(), any()))
                .thenReturn(new IntentModeService.Changed(setting("watch", 4L)));
        mvc.perform(bearer(change("{\"state\":\"watch_only\",\"reason\":\"" + WHY + "\"}", "\"v3\""), admin())
                        .header("X-Request-Id", "id with spaces <b>" + "x".repeat(80)))
                .andExpect(status().isOk());
        ArgumentCaptor<String> id = ArgumentCaptor.forClass(String.class);
        verify(modes).change(eq(TestTokens.TENANT), eq(IntentMode.WATCH), eq(3L), eq(WHY), eq(TestTokens.SUB),
                eq("gw-admin"), id.capture());
        assertThat(id.getValue()).matches("[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}");
    }

    @Test
    @DisplayName("a change made from an old reading: 412 with a plain sentence, and the setting now with its version")
    void changeFromOldReading() throws Exception {
        MockMvc mvc = mvc();
        when(bean(IntentModeService.class).change(any(), any(), anyLong(), any(), any(), any(), any()))
                .thenReturn(new IntentModeService.Conflict(setting("off", 5L)));
        mvc.perform(bearer(change(GOOD, "\"v3\""), admin()))
                .andExpect(status().isPreconditionFailed())
                .andExpect(header().string("ETag", "\"v5\""))
                .andExpect(jsonPath("$.error").value("Someone else changed this setting. Reload it and try again."))
                .andExpect(jsonPath("$.current.state").value("off"))
                .andExpect(jsonPath("$.current.version").value(5));
    }

    @Test
    @DisplayName("a state that isn't Off, Watch only or On, no body or one that can't be read, or a reason the gateway "
            + "refuses: 400 with one plain sentence")
    void badChange() throws Exception {
        MockMvc mvc = mvc();
        IntentModeService modes = bean(IntentModeService.class);
        String sentence = "Choose Off, Watch only or On and give a reason of 10 to 500 characters.";
        for (String body : new String[]{"{\"state\":\"maybe\",\"reason\":\"" + WHY + "\"}",
                "{\"reason\":\"" + WHY + "\"}", "", "not json at all", "{\"state\":[\"on\"]}"}) {
            mvc.perform(bearer(change(body, "\"v3\""), admin()))
                    .andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$.error").value(sentence));
        }
        verify(modes, never()).change(any(), any(), anyLong(), any(), any(), any(), any());
        when(modes.change(any(), any(), anyLong(), any(), any(), any(), any()))
                .thenReturn(new IntentModeService.InvalidReason());
        mvc.perform(bearer(change("{\"state\":\"off\",\"reason\":\"short\"}", "\"v3\""), admin()))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error").value(sentence));
    }

    @Test
    @DisplayName("a tenant without a working sign-in: 403; the database unavailable: 503 with when to try again; the "
            + "same state again: 200 with the setting")
    void otherAnswers() throws Exception {
        MockMvc mvc = mvc();
        IntentModeService modes = bean(IntentModeService.class);
        when(modes.change(any(), any(), anyLong(), any(), any(), any(), any()))
                .thenReturn(new IntentModeService.NotLinked())
                .thenReturn(new IntentModeService.Unavailable())
                .thenReturn(new IntentModeService.Unchanged(setting("on", 3L)));
        mvc.perform(bearer(change(GOOD, "\"v3\""), admin()))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.error")
                        .value("This tenant has no sign-in set up, so its setting can't be changed here."));
        mvc.perform(bearer(change(GOOD, "\"v3\""), admin()))
                .andExpect(status().isServiceUnavailable())
                .andExpect(header().string("Retry-After", "5"))
                .andExpect(jsonPath("$.error").value("The setting can't be changed right now. Try again shortly."));
        mvc.perform(bearer(change(GOOD, "\"v3\""), admin()))
                .andExpect(status().isOk())
                .andExpect(header().string("ETag", "\"v3\""))
                .andExpect(jsonPath("$.state").value("on"));
    }

    @Test
    @DisplayName("a change without a sign-in, or with a console sign-in, never reaches the setting")
    void changeNeedsTheAdmin() throws Exception {
        MockMvc mvc = mvc();
        mvc.perform(change(GOOD, "\"v3\"")).andExpect(status().isUnauthorized());
        mvc.perform(bearer(change(GOOD, "\"v3\""), token(TestTokens.console(Instant.now()))))
                .andExpect(status().isUnauthorized());
        verify(bean(IntentModeService.class), never())
                .change(any(), any(), anyLong(), any(), any(), any(), any());
    }

    // ---- the demo tools' machine sign-in (build order step 2)

    private static JWTClaimsSet.Builder machine(Instant now) {
        return TestTokens.admin(now).claim("azp", "ws-demo-tools").claim("auth_time", null)
                .claim("preferred_username", "service-account-ws-demo-tools");
    }

    @Test
    @DisplayName("the demo tools' machine sign-in works on their routes, is named as the machine, and is recorded once")
    void machineOnItsRoutes() throws Exception {
        MockMvc mvc = mvc();
        String pass = token(machine(Instant.now()));
        mvc.perform(bearer(post("/api/admin/policies"), pass).header("X-WS-Tenant", TestTokens.TENANT))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.actor").value("ws-demo-tools (machine)"))
                .andExpect(jsonPath("$.tenant").value(TestTokens.TENANT));
        mvc.perform(bearer(get("/api/admin/audit/logs"), pass))
                .andExpect(status().isOk()).andExpect(jsonPath("$.actor").value("ws-demo-tools (machine)"));
        mvc.perform(bearer(post("/api/admin/mcp-servers/broker/reconnect"), pass))
                .andExpect(status().isOk()).andExpect(jsonPath("$.actor").value("ws-demo-tools (machine)"));
        verify(bean(GatewayAuditService.class), times(1)).auditAdminMachineSignedIn(eq("ws-demo-tools"),
                eq(TestTokens.SUB), eq(TestTokens.TENANT), any(), eq("POST"), eq("/api/admin/policies"), any(), any());
        mvc.perform(bearer(get("/api/admin/audit/logs"), token(machine(Instant.now()))))
                .andExpect(status().isOk());
        verify(bean(GatewayAuditService.class), times(2)).auditAdminMachineSignedIn(any(), any(), any(), any(), any(),
                any(), any(), any());
    }

    @Test
    @DisplayName("a machine sign-in never changes the intent setting, sign-in settings or people, nor removes agents")
    void machineRefusedElsewhere() throws Exception {
        MockMvc mvc = mvc();
        String pass = token(machine(Instant.now()));
        mvc.perform(bearer(put("/api/admin/intent/probe"), pass))
                .andExpect(status().isForbidden()).andExpect(content().string(containsString("machine sign-in")));
        mvc.perform(bearer(post("/api/admin/auth-config/probe"), pass)).andExpect(status().isForbidden());
        mvc.perform(bearer(get("/api/admin/auth-config/probe"), pass)).andExpect(status().isForbidden());
        mvc.perform(bearer(post("/api/admin/human-users/u-1/block"), pass)).andExpect(status().isForbidden());
        mvc.perform(bearer(delete("/api/admin/agents/a-1"), pass)).andExpect(status().isForbidden());
        // step 13: ending people's requests or withdrawing their cards is for a person who is an admin
        mvc.perform(bearer(post("/api/admin/intent/runs/r-1/end"), pass)).andExpect(status().isForbidden());
        mvc.perform(bearer(post("/api/admin/intent/approvals/c-1/withdraw"), pass)).andExpect(status().isForbidden());
        mvc.perform(bearer(post("/api/admin/intent/approvals/c-1/end-request"), pass))
                .andExpect(status().isForbidden());
        verify(bean(GatewayAuditService.class), never()).auditAdminMachineSignedIn(any(), any(), any(), any(), any(),
                any(), any(), any());
    }

    @Test
    @DisplayName("a machine change counts its sign-in from when its pass was issued")
    void machineChangeNeedsAFreshPass() throws Exception {
        Instant now = Instant.now();
        String stale = token(machine(now).issueTime(java.util.Date.from(now.minusSeconds(20 * 60))));
        mvc().perform(bearer(post("/api/admin/policies"), stale)).andExpect(status().isUnauthorized());
    }

    @Test
    @DisplayName("any sign-in sent to an admin route is checked; without one, the routes not yet closed stay open")
    void sentSignInsAreChecked() throws Exception {
        MockMvc mvc = mvc();
        mvc.perform(bearer(get("/api/admin/audit/logs"), token(TestTokens.console(Instant.now()))))
                .andExpect(status().isUnauthorized());
        mvc.perform(bearer(get("/api/admin/audit/logs"), "not-a-token")).andExpect(status().isUnauthorized());
        mvc.perform(bearer(post("/api/admin/policies"), token(machine(Instant.now()).claim("azp", "other-machine"))))
                .andExpect(status().isUnauthorized());
        mvc.perform(get("/api/admin/audit/logs").header("X-WS-Tenant", TestTokens.TENANT))
                .andExpect(status().isOk()).andExpect(jsonPath("$.actor").value(nullValue()));
        mvc.perform(bearer(post("/api/admin/policies"), admin()))
                .andExpect(status().isOk()).andExpect(jsonPath("$.actor").value("gw-admin"));
    }

    @Test
    @DisplayName("policies, custom attributes and capability profiles need a gateway admin, reads included, and "
            + "their tenant is the sign-in's")
    void policyRoutesNeedTheAdmin() throws Exception {
        MockMvc mvc = mvc();
        for (var call : java.util.List.of(get("/api/admin/policies"), post("/api/admin/policies"),
                get("/api/admin/custom-attributes"), post("/api/admin/custom-attributes"),
                get("/api/admin/capability-profiles"), put("/api/admin/capability-profiles/p-1"))) {
            mvc.perform(call.header("X-WS-Tenant", TestTokens.TENANT))
                    .andExpect(status().isUnauthorized())
                    .andExpect(header().string("WWW-Authenticate", "Bearer"))
                    .andExpect(jsonPath("$.error").value(AdminRefusal.NO_TOKEN.message()));
        }
        mvc.perform(bearer(get("/api/admin/policies"), token(TestTokens.console(Instant.now()))))
                .andExpect(status().isUnauthorized());
        mvc.perform(bearer(get("/api/admin/policies"), admin()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.actor").value("gw-admin"))
                .andExpect(jsonPath("$.tenant").value(TestTokens.TENANT));
        mvc.perform(bearer(get("/api/admin/custom-attributes"), admin()).header("X-WS-Tenant", "someone.else"))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.error").value(AdminRefusal.OTHER_TENANT.message()));
        mvc.perform(bearer(put("/api/admin/capability-profiles/p-1"), admin()).header("X-WS-Tenant", TestTokens.TENANT))
                .andExpect(status().isOk()).andExpect(jsonPath("$.tenant").value(TestTokens.TENANT));
    }

    @Test
    @DisplayName("the demo tools' machine sign-in reads policies and profiles, but never custom attributes or a "
            + "profile's rules")
    void machineOnPolicyRoutes() throws Exception {
        MockMvc mvc = mvc();
        String pass = token(machine(Instant.now()));
        mvc.perform(bearer(get("/api/admin/policies"), pass))
                .andExpect(status().isOk()).andExpect(jsonPath("$.actor").value("ws-demo-tools (machine)"));
        mvc.perform(bearer(get("/api/admin/capability-profiles"), pass)).andExpect(status().isOk());
        mvc.perform(bearer(get("/api/admin/custom-attributes"), pass))
                .andExpect(status().isForbidden()).andExpect(content().string(containsString("machine sign-in")));
        mvc.perform(bearer(post("/api/admin/custom-attributes"), pass)).andExpect(status().isForbidden());
        mvc.perform(bearer(put("/api/admin/capability-profiles/p-1"), pass)).andExpect(status().isForbidden());
    }

    @Test
    @DisplayName("tool servers, direct tool runs, agents, service identities, people, signing keys and the access map "
            + "need a gateway admin, reads included, and their tenant is the sign-in's")
    void operationsRoutesNeedTheAdmin() throws Exception {
        MockMvc mvc = mvc();
        for (var call : List.of(get("/api/admin/mcp-servers"), post("/api/admin/mcp-servers"),
                post("/api/admin/mcp-servers/test"), post("/api/admin/mcp-servers/broker/test"),
                post("/api/admin/mcp-servers/broker/reconnect"), get("/api/mcp/servers"),
                post("/api/mcp/servers/broker/tools/broker_place_order"), get("/api/admin/agents"),
                post("/api/admin/agents/a-1/approve"), delete("/api/admin/agents/a-1"), get("/api/admin/a2a/agents"),
                get("/api/admin/nhis"), get("/api/admin/human-users"), get("/api/admin/sts/keys"),
                post("/api/admin/sts/keys/rotate"), get("/api/admin/keys"), post("/api/admin/keys/rotate"),
                get("/api/admin/access-graph"), get("/api/admin/dashboard/in-flight"))) {
            mvc.perform(call.header("X-WS-Tenant", TestTokens.TENANT))
                    .andExpect(status().isUnauthorized())
                    .andExpect(header().string("WWW-Authenticate", "Bearer"))
                    .andExpect(jsonPath("$.error").value(AdminRefusal.NO_TOKEN.message()));
        }
        mvc.perform(bearer(get("/api/mcp/servers"), token(TestTokens.console(Instant.now()))))
                .andExpect(status().isUnauthorized());
        for (String read : List.of("/api/admin/mcp-servers", "/api/mcp/servers", "/api/admin/agents",
                "/api/admin/a2a/agents", "/api/admin/nhis", "/api/admin/human-users", "/api/admin/sts/keys",
                "/api/admin/keys", "/api/admin/access-graph", "/api/admin/dashboard/in-flight")) {
            mvc.perform(bearer(get(read), admin()))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.actor").value("gw-admin"))
                    .andExpect(jsonPath("$.tenant").value(TestTokens.TENANT));
        }
        mvc.perform(bearer(get("/api/mcp/servers"), admin()).header("X-WS-Tenant", "someone.else"))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.error").value(AdminRefusal.OTHER_TENANT.message()));
        mvc.perform(bearer(post("/api/mcp/servers/broker/tools/broker_place_order"), admin()))
                .andExpect(status().isOk()).andExpect(jsonPath("$.actor").value("gw-admin"));
        // the records and the rest of the overview stay open without a sign-in until step 5
        mvc.perform(get("/api/admin/audit/logs").header("X-WS-Tenant", TestTokens.TENANT)).andExpect(status().isOk());
        mvc.perform(get("/api/admin/dashboard/summary").header("X-WS-Tenant", TestTokens.TENANT))
                .andExpect(status().isOk());
    }

    @Test
    @DisplayName("the demo tools' machine sign-in reads agents and tool servers and reconnects one, but never runs a "
            + "tool, tests or adds a server, or reads identities, people, signing keys or the access map")
    void machineOnOperationsRoutes() throws Exception {
        MockMvc mvc = mvc();
        String pass = token(machine(Instant.now()));
        mvc.perform(bearer(get("/api/admin/agents"), pass))
                .andExpect(status().isOk()).andExpect(jsonPath("$.actor").value("ws-demo-tools (machine)"));
        mvc.perform(bearer(get("/api/admin/mcp-servers"), pass)).andExpect(status().isOk());
        mvc.perform(bearer(post("/api/admin/mcp-servers/broker/reconnect"), pass)).andExpect(status().isOk());
        for (var call : List.of(get("/api/mcp/servers"), post("/api/mcp/servers/broker/tools/broker_place_order"),
                get("/api/admin/nhis"), get("/api/admin/human-users"), get("/api/admin/sts/keys"),
                get("/api/admin/keys"), post("/api/admin/keys/rotate"),
                get("/api/admin/access-graph"), get("/api/admin/a2a/agents"), post("/api/admin/mcp-servers/test"),
                get("/api/admin/dashboard/in-flight"),
                post("/api/admin/mcp-servers"), post("/api/admin/agents/a-1/approve"))) {
            mvc.perform(bearer(call, pass))
                    .andExpect(status().isForbidden()).andExpect(content().string(containsString("machine sign-in")));
        }
    }

    // ---- who may read and change

    @Test
    @DisplayName("no sign-in: 401 with a plain sentence, the Bearer challenge, and nothing cached")
    void noToken() throws Exception {
        mvc().perform(get(MODE))
                .andExpect(status().isUnauthorized())
                .andExpect(header().string("WWW-Authenticate", "Bearer"))
                .andExpect(header().string("Cache-Control", "no-store"))
                .andExpect(jsonPath("$.error").value(AdminRefusal.NO_TOKEN.message()));
        verify(bean(IntentModeService.class), never()).current(anyString());
    }

    @Test
    @DisplayName("an unreadable sign-in: 401 with invalid_token")
    void badToken() throws Exception {
        mvc().perform(bearer(get(MODE), "abc"))
                .andExpect(status().isUnauthorized())
                .andExpect(header().string("WWW-Authenticate", "Bearer error=\"invalid_token\""));
    }

    @Test
    @DisplayName("a console sign-in (another client, no admin audience) is refused, even holding the admin role")
    void consoleToken() throws Exception {
        mvc().perform(bearer(get(MODE), token(TestTokens.console(Instant.now()))))
                .andExpect(status().isUnauthorized());
    }

    @Test
    @DisplayName("a dashboard sign-in without the gateway-admin role: 403")
    void notAdmin() throws Exception {
        String token = token(TestTokens.admin(Instant.now()).claim("realm_access",
                Map.of("roles", List.of("default-roles-ws-gateway"))));
        mvc().perform(bearer(get(MODE), token))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.error").value(AdminRefusal.NOT_ADMIN.message()));
    }

    @Test
    @DisplayName("an admin blocked anywhere, in any tenant, or with a record whose status is missing or unknown: 403")
    void accountNotActive() throws Exception {
        MockMvc mvc = mvc();
        GatewayHumanUserRepository people = bean(GatewayHumanUserRepository.class);
        for (List<String> statuses : List.of(List.of("BLOCKED"), List.of("blocked "), List.of("ACTIVE", "BLOCKED"),
                List.of("PENDING", "BLOCKED"), List.of("SUSPENDED"), List.of(""), Arrays.asList("ACTIVE", null))) {
            when(people.findStatusesByIdpSubject(TestTokens.SUB)).thenReturn(statuses);
            mvc.perform(bearer(get(MODE), admin()))
                    .andExpect(status().isForbidden())
                    .andExpect(jsonPath("$.error").value(AdminRefusal.ACCOUNT_NOT_ACTIVE.message()));
        }
        verify(bean(IntentModeService.class), never()).current(anyString());
    }

    @Test
    @DisplayName("an active account, one still waiting for approval (the gateway met them, say through a console), or no "
            + "record at all yet: allowed; the account can't be read: 503, not allowed")
    void accountActive() throws Exception {
        MockMvc mvc = mvc();
        GatewayHumanUserRepository people = bean(GatewayHumanUserRepository.class);
        for (List<String> statuses : List.of(List.<String>of(), List.of("ACTIVE"), List.of("ACTIVE", "active"),
                List.of("PENDING"), List.of(" pending"), List.of("ACTIVE", "PENDING"))) {
            when(people.findStatusesByIdpSubject(TestTokens.SUB)).thenReturn(statuses);
            mvc.perform(bearer(get(MODE), admin())).andExpect(status().isOk());
        }
        when(people.findStatusesByIdpSubject(TestTokens.SUB)).thenThrow(new IllegalStateException("db down"));
        mvc.perform(bearer(get(MODE), admin())).andExpect(status().isServiceUnavailable());
    }

    @Test
    @DisplayName("the setting is read with its version as the ETag; the tenant comes from the sign-in, no header needed")
    void readsTheSetting() throws Exception {
        mvc().perform(bearer(get(MODE), admin()))
                .andExpect(status().isOk())
                .andExpect(header().string("ETag", "\"v3\""))
                .andExpect(header().string("Cache-Control", "no-store"))
                .andExpect(jsonPath("$.state").value("watch"))
                .andExpect(jsonPath("$.version").value(3));
        verify(bean(IntentModeService.class)).current(TestTokens.TENANT);
    }

    @Test
    @DisplayName("the intent rule list needs the admin, and gives each rule's state in the tenant's setting")
    void ruleListNeedsTheAdmin() throws Exception {
        MockMvc mvc = mvc();
        mvc.perform(get("/api/admin/intent/rules")).andExpect(status().isUnauthorized());
        mvc.perform(get("/api/admin/intent/mode/history")).andExpect(status().isUnauthorized());
        mvc.perform(bearer(get("/api/admin/intent/rules"), admin()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.state").value("watch"))
                .andExpect(jsonPath("$.rules[0].title").value("Outside the request"))
                .andExpect(jsonPath("$.rules[0].state").value("Watched, not enforced"));
    }

    @Test
    @DisplayName("a tenant header naming another tenant: 403 and nothing read; the same tenant is fine")
    void forgedTenant() throws Exception {
        MockMvc mvc = mvc();
        mvc.perform(bearer(get(MODE), admin()).header("X-WS-Tenant", "someone.else"))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.error").value(AdminRefusal.OTHER_TENANT.message()));
        verify(bean(IntentModeService.class), never()).current(anyString());
        mvc.perform(bearer(get(MODE), admin()).header("X-WS-Tenant", TestTokens.TENANT))
                .andExpect(status().isOk());
    }

    @Test
    @DisplayName("a change with a sign-in older than 15 minutes: 401 with the step-up challenge the dashboard can read; "
            + "reads don't need a recent sign-in")
    void recentSignInForChanges() throws Exception {
        String stale = token(TestTokens.admin(Instant.now())
                .claim("auth_time", Instant.now().minus(Duration.ofMinutes(16)).getEpochSecond()));
        MockMvc mvc = mvc();
        mvc.perform(bearer(put("/api/admin/intent/probe"), stale).header("Origin", DASHBOARD))
                .andExpect(status().isUnauthorized())
                .andExpect(header().string("WWW-Authenticate", "Bearer error=\"insufficient_user_authentication\", "
                        + "error_description=\"A recent sign-in is required\", max_age=900"))
                .andExpect(header().string("Access-Control-Allow-Origin", DASHBOARD))
                .andExpect(header().string("Access-Control-Expose-Headers", containsString("WWW-Authenticate")))
                .andExpect(jsonPath("$.error").value(AdminRefusal.SIGN_IN_TOO_OLD.message()));
        mvc.perform(bearer(get(MODE), stale)).andExpect(status().isOk());
        // checks and drafts sent as POST change nothing, so they don't need one either; saving still does
        mvc.perform(bearer(post("/api/admin/policies/validate"), stale)).andExpect(status().isOk());
        mvc.perform(bearer(post("/api/admin/policies/chat"), stale)).andExpect(status().isOk());
        mvc.perform(bearer(post("/api/admin/intent/setup/drafts/d-1/check"), stale)).andExpect(status().isOk());
        mvc.perform(bearer(post("/api/admin/mcp-servers/test"), stale)).andExpect(status().isOk());
        mvc.perform(bearer(post("/api/admin/mcp-servers/broker/test"), stale)).andExpect(status().isOk());
        // step 13: ending a request or withdrawing a card only takes authority away, like the person's own Stop
        mvc.perform(bearer(post("/api/admin/intent/runs/r-1/end"), stale)).andExpect(status().isOk());
        mvc.perform(bearer(post("/api/admin/intent/approvals/c-1/end-request"), stale)).andExpect(status().isOk());
        mvc.perform(bearer(post("/api/admin/intent/approvals/c-1/withdraw"), stale)).andExpect(status().isOk());
        // step 39: taking a mark away only takes authority away too; asking for one loosens, so it needs one
        mvc.perform(bearer(post("/api/admin/intent/setup/marks/m-1/remove"), stale)).andExpect(status().isOk());
        // step 96: so does taking a field mark away
        mvc.perform(bearer(post("/api/admin/intent/setup/relations/marks/m-1/remove"), stale))
                .andExpect(status().isOk());
        // step 40: Check again reads now what the nightly check and the retries read anyway, approving nothing
        mvc.perform(bearer(post("/api/admin/mcp-servers/broker/check"), stale)).andExpect(status().isOk());
        mvc.perform(bearer(post("/api/admin/a2a/agents/news/check"), stale)).andExpect(status().isOk());
        // step 57: checking a saved run report file only reads the file
        mvc.perform(bearer(post("/api/admin/intent/runs/check-file"), stale).contentType("application/json")
                .content("{}")).andExpect(status().isOk()).andExpect(jsonPath("$.ok").value(false))
                .andExpect(jsonPath("$.file").value("NOT_A_REPORT"));
        // step 61: trying two values with a door's kind of value reads the pack and changes nothing
        mvc.perform(bearer(post("/api/admin/intent/doors/d-1/pack/kinds/company/match"), stale))
                .andExpect(status().isOk());
        // step 77: measuring a door's request form reads its examples with the reader and changes nothing
        mvc.perform(bearer(post("/api/admin/intent/doors/d-1/capture-form/measure"), stale))
                .andExpect(status().isOk());
        for (var check : java.util.List.of(post("/api/admin/mcp-servers/broker/check"),
                post("/api/admin/a2a/agents/news/check"))) {
            mvc.perform(check.header("X-WS-Tenant", TestTokens.TENANT)).andExpect(status().isUnauthorized())
                    .andExpect(jsonPath("$.error").value(AdminRefusal.NO_TOKEN.message()));
        }
        for (var change : java.util.List.of(post("/api/admin/a2a/agents/news/check/"),
                put("/api/admin/a2a/agents/news/check"), post("/api/admin/a2a/agents/news/x/check"),
                post("/api/admin/a2a/agents/check"), post("/api/admin/mcp-servers/broker/check/x"),
                put("/api/admin/mcp-servers/broker/check"), post("/api/admin/a2a/agents/news"))) {
            mvc.perform(bearer(change, stale)).andExpect(status().isUnauthorized())
                    .andExpect(jsonPath("$.error").value(AdminRefusal.SIGN_IN_TOO_OLD.message()));
        }
        for (var change : java.util.List.of(post("/api/admin/intent/runs/r-1/end/"),
                post("/api/admin/intent/runs/r-1/x/end"), put("/api/admin/intent/approvals/c-1/withdraw"),
                post("/api/admin/intent/approvals/c-1/withdraw/x"), post("/api/admin/intent/runs/end"),
                post("/api/admin/intent/setup/marks"), post("/api/admin/intent/setup/marks/m-1/remove/"),
                put("/api/admin/intent/setup/marks/m-1/remove"), post("/api/admin/intent/setup/marks/remove"),
                post("/api/admin/intent/setup/marks/m-1/x/remove"), post("/api/admin/intent/runs/check-file/"),
                post("/api/admin/intent/setup/relations/marks"),
                post("/api/admin/intent/setup/relations/marks/m-1/remove/"),
                put("/api/admin/intent/setup/relations/marks/m-1/remove"),
                put("/api/admin/intent/runs/check-file"), post("/api/admin/intent/runs/check-file/x"),
                put("/api/admin/intent/doors/d-1/pack/kinds/company/match"),
                post("/api/admin/intent/doors/d-1/pack/kinds/company/match/x"),
                post("/api/admin/intent/doors/d-1/pack/kinds/match"),
                post("/api/admin/intent/doors/d-1/pack/kinds/company"),
                put("/api/admin/intent/doors/d-1/capture-form/measure"),
                post("/api/admin/intent/doors/d-1/capture-form/measure/x"),
                post("/api/admin/intent/doors/d-1/capture-form"),
                post("/api/admin/intent/doors/capture-form/measure"))) {
            mvc.perform(bearer(change, stale)).andExpect(status().isUnauthorized())
                    .andExpect(jsonPath("$.error").value(AdminRefusal.SIGN_IN_TOO_OLD.message()));
        }
        for (var change : java.util.List.of(post("/api/admin/policies"), post("/api/admin/policies/chat/save"),
                post("/api/admin/intent/setup/drafts/d-1/approve"), put("/api/admin/capability-profiles/p-1"),
                post("/api/admin/intent/setup/changes/c-1/approve"), post("/api/admin/intent/setup/labels/import"),
                post("/api/admin/custom-attributes"), post("/api/admin/policies/validate/"),
                post("/api/admin/mcp-servers"), post("/api/admin/mcp-servers/broker/connect"),
                post("/api/admin/mcp-servers/test/connect"), post("/api/mcp/servers/broker/tools/broker_place_order"),
                post("/api/admin/agents/a-1/approve"), post("/api/admin/sts/keys/rotate"),
                post("/api/admin/keys/rotate"))) {
            mvc.perform(bearer(change, stale)).andExpect(status().isUnauthorized())
                    .andExpect(jsonPath("$.error").value(AdminRefusal.SIGN_IN_TOO_OLD.message()));
        }
        mvc.perform(bearer(put("/api/admin/intent/probe"), admin()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.actor").value("gw-admin"));
        mvc.perform(bearer(post("/api/admin/intent/setup/marks"), admin())).andExpect(status().isOk());
    }

    @Test
    @DisplayName("who made a change comes from the sign-in; an X-Admin-User header is ignored")
    void actorFromTheSignIn() throws Exception {
        mvc().perform(bearer(post("/api/admin/human-users/42/block"), admin()).header("X-Admin-User", "mallory"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.actor").value("gw-admin"))
                .andExpect(jsonPath("$.tenant").value(TestTokens.TENANT));
    }

    @Test
    @DisplayName("sign-in settings changes and people need the admin; the sign-in settings' reads are unchanged")
    void changesNeedTheAdmin() throws Exception {
        MockMvc mvc = mvc();
        when(bean(GatewayAuthConfigRepository.class).existsByEnabledTrueAndAuthMode("oauth2")).thenReturn(true);
        mvc.perform(post("/api/admin/human-users/42/block")).andExpect(status().isUnauthorized());
        mvc.perform(delete("/api/admin/auth-config/probe")).andExpect(status().isUnauthorized());
        mvc.perform(post("/api/admin/auth-config/probe")).andExpect(status().isUnauthorized());
        String notAdmin = token(TestTokens.admin(Instant.now()).claim("realm_access", Map.of("roles", List.of())));
        mvc.perform(bearer(post("/api/admin/human-users/42/block"), notAdmin)).andExpect(status().isForbidden());
        mvc.perform(bearer(delete("/api/admin/auth-config/probe"), admin())).andExpect(status().isOk());

        mvc.perform(get("/api/admin/auth-config/probe").header("X-WS-Tenant", "t1"))
                .andExpect(status().isOk()).andExpect(jsonPath("$.tenant").value("t1"));
        // people's reads need the admin too since build order step 4
        mvc.perform(get("/api/admin/human-users").header("X-WS-Tenant", "t1")).andExpect(status().isUnauthorized());
    }

    // ---- the first sign-in setup

    @Test
    @DisplayName("first setup: from this machine, with no sign-in set up, no Origin or the dashboard's: allowed, "
            + "recorded as setup; read fresh on every call")
    void firstSetupAllowed() throws Exception {
        MockMvc mvc = mvc();
        GatewayAuthConfigRepository repository = bean(GatewayAuthConfigRepository.class);
        mvc.perform(post("/api/admin/auth-config/probe").header("X-WS-Tenant", "t1"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.actor").value(nullValue()));
        mvc.perform(from(post("/api/admin/auth-config/probe"), "::1").header("X-WS-Tenant", "t1")
                .header("Origin", DASHBOARD)).andExpect(status().isOk());
        verify(repository, times(2)).existsByEnabledTrueAndAuthMode("oauth2");

        when(repository.existsByEnabledTrueAndAuthMode("oauth2")).thenReturn(true);
        mvc.perform(post("/api/admin/auth-config/probe").header("X-WS-Tenant", "t1"))
                .andExpect(status().isUnauthorized());
    }

    @Test
    @DisplayName("first setup is refused from another machine, from another page, with a sign-in present, "
            + "when the settings can't be read, and for people changes")
    void firstSetupRefused() throws Exception {
        MockMvc mvc = mvc();
        mvc.perform(from(post("/api/admin/auth-config/probe"), "10.1.2.3").header("X-WS-Tenant", "t1"))
                .andExpect(status().isUnauthorized());
        mvc.perform(post("/api/admin/auth-config/probe").header("X-WS-Tenant", "t1").header("Origin", OLD_DASHBOARD))
                .andExpect(status().isForbidden());
        mvc.perform(bearer(post("/api/admin/auth-config/probe"), "abc").header("X-WS-Tenant", "t1"))
                .andExpect(status().isUnauthorized());
        mvc.perform(post("/api/admin/human-users/42/block").header("X-WS-Tenant", "t1"))
                .andExpect(status().isUnauthorized());
        when(bean(GatewayAuthConfigRepository.class).existsByEnabledTrueAndAuthMode("oauth2"))
                .thenThrow(new IllegalStateException("db down"));
        mvc.perform(post("/api/admin/auth-config/probe").header("X-WS-Tenant", "t1"))
                .andExpect(status().isUnauthorized());
    }

    @Test
    @DisplayName("first setup through a proxy on this machine is allowed only when the address the proxy forwarded for "
            + "is this machine's too: a forwarded address can refuse a setup change, never allow one (M1 final review)")
    void firstSetupThroughALocalProxy() throws Exception {
        MockMvc mvc = mvc();
        mvc.perform(post("/api/admin/auth-config/probe").header("X-WS-Tenant", "t1")
                .header("X-Forwarded-For", "203.0.113.9")).andExpect(status().isUnauthorized());
        mvc.perform(post("/api/admin/auth-config/probe").header("X-WS-Tenant", "t1")
                .header("X-Forwarded-For", "127.0.0.1")).andExpect(status().isOk());
        mvc.perform(from(post("/api/admin/auth-config/probe"), "10.1.2.3").header("X-WS-Tenant", "t1")
                .header("X-Forwarded-For", "127.0.0.1")).andExpect(status().isUnauthorized());
    }

    @Test
    @DisplayName("first setup is refused when the settings file turns sign-in on, whatever the database says")
    void firstSetupRefusedWhenFileSaysOauth2() throws Exception {
        mvc(Map.of("ws.gateway.auth.mode", "oauth2"))
                .perform(post("/api/admin/auth-config/probe").header("X-WS-Tenant", "t1"))
                .andExpect(status().isUnauthorized());
        verify(bean(GatewayAuthConfigRepository.class), never()).existsByEnabledTrueAndAuthMode(anyString());
    }

    // ---- browsers

    @Test
    @DisplayName("the dashboard's address may ask first, for a DELETE on sign-in settings and a PUT with "
            + "Authorization and If-Match; another address is refused; no cookies are allowed")
    void preflight() throws Exception {
        MockMvc mvc = mvc();
        mvc.perform(options("/api/admin/auth-config/probe").header("Origin", DASHBOARD)
                        .header("Access-Control-Request-Method", "DELETE")
                        .header("Access-Control-Request-Headers", "authorization"))
                .andExpect(status().isOk())
                .andExpect(header().string("Access-Control-Allow-Origin", DASHBOARD))
                .andExpect(header().doesNotExist("Access-Control-Allow-Credentials"));
        mvc.perform(options("/api/admin/intent/probe").header("Origin", DASHBOARD)
                        .header("Access-Control-Request-Method", "PUT")
                        .header("Access-Control-Request-Headers", "authorization,if-match,content-type"))
                .andExpect(status().isOk())
                .andExpect(header().string("Access-Control-Allow-Origin", DASHBOARD))
                .andExpect(header().string("Access-Control-Allow-Headers", containsString("if-match")));
        mvc.perform(options(MODE).header("Origin", OLD_DASHBOARD)
                        .header("Access-Control-Request-Method", "GET")
                        .header("Access-Control-Request-Headers", "authorization"))
                .andExpect(status().isForbidden());
        // the policy routes follow the same rules as the rest of the admin chain
        mvc.perform(options("/api/admin/capability-profiles/p-1").header("Origin", DASHBOARD)
                        .header("Access-Control-Request-Method", "PUT")
                        .header("Access-Control-Request-Headers", "authorization,content-type"))
                .andExpect(status().isOk())
                .andExpect(header().string("Access-Control-Allow-Origin", DASHBOARD))
                .andExpect(header().doesNotExist("Access-Control-Allow-Credentials"));
        mvc.perform(options("/api/mcp/servers/broker/tools/broker_place_order").header("Origin", DASHBOARD)
                        .header("Access-Control-Request-Method", "POST")
                        .header("Access-Control-Request-Headers", "authorization,content-type"))
                .andExpect(status().isOk())
                .andExpect(header().string("Access-Control-Allow-Origin", DASHBOARD));
        for (String route : java.util.List.of("/api/admin/policies", "/api/admin/custom-attributes",
                "/api/admin/capability-profiles", "/api/admin/mcp-servers", "/api/mcp/servers", "/api/admin/agents",
                "/api/admin/a2a/agents", "/api/admin/nhis", "/api/admin/human-users", "/api/admin/sts/keys",
                "/api/admin/keys", "/api/admin/access-graph", "/api/admin/dashboard/in-flight")) {
            mvc.perform(options(route).header("Origin", OLD_DASHBOARD)
                            .header("Access-Control-Request-Method", "GET")
                            .header("Access-Control-Request-Headers", "authorization"))
                    .andExpect(status().isForbidden());
        }
        mvc.perform(bearer(get("/api/admin/policies"), admin()).header("Origin", OLD_DASHBOARD))
                .andExpect(status().isForbidden());
        mvc.perform(bearer(get(MODE), admin()).header("Origin", OLD_DASHBOARD)).andExpect(status().isForbidden());
        mvc.perform(bearer(get(MODE), admin()).header("Origin", DASHBOARD))
                .andExpect(status().isOk())
                .andExpect(header().string("Access-Control-Allow-Origin", DASHBOARD))
                .andExpect(header().string("Access-Control-Expose-Headers", containsString("ETag")));
    }

    @Test
    @DisplayName("a refusal from the dashboard's address still carries the headers the dashboard needs to read it")
    void refusalReadableByTheDashboard() throws Exception {
        mvc().perform(get(MODE).header("Origin", DASHBOARD))
                .andExpect(status().isUnauthorized())
                .andExpect(header().string("Access-Control-Allow-Origin", DASHBOARD))
                .andExpect(header().string("Access-Control-Expose-Headers", containsString("WWW-Authenticate")));
    }

    // ---- records

    @Test
    @DisplayName("refusals are counted per reason, address and minute and written as one record with the count")
    void refusalsCounted() throws Exception {
        MockMvc mvc = mvc();
        mvc.perform(get(MODE)).andExpect(status().isUnauthorized());
        mvc.perform(get(MODE)).andExpect(status().isUnauthorized());
        // a header alone never files a refusal under a tenant
        mvc.perform(get(MODE).header("X-WS-Tenant", TestTokens.TENANT)).andExpect(status().isUnauthorized());
        mvc.perform(bearer(get(MODE), admin()).header("X-WS-Tenant", "someone.else"))
                .andExpect(status().isForbidden());
        String notAdmin = token(TestTokens.admin(Instant.now()).claim("realm_access",
                Map.of("roles", List.of("default-roles-ws-gateway"))));
        mvc.perform(bearer(get(MODE), notAdmin)).andExpect(status().isForbidden());
        GatewayAuditService audit = bean(GatewayAuditService.class);
        verify(audit, never()).auditAdminCallRefused(anyString(), anyString(), anyString(), any(), anyInt(), any());
        bean(AdminRefusalRecorder.class).writeAll();
        verify(audit).auditAdminCallRefused(eq("NO_TOKEN"), anyString(), eq("127.0.0.1"), any(), eq(3), isNull());
        // a verified sign-in files the refusal under its own tenant (not the one the header named)
        verify(audit).auditAdminCallRefused(eq("OTHER_TENANT"), anyString(), eq("127.0.0.1"), any(), eq(1),
                eq(TestTokens.TENANT));
        verify(audit).auditAdminCallRefused(eq("NOT_ADMIN"), anyString(), eq("127.0.0.1"), any(), eq(1),
                eq(TestTokens.TENANT));
    }

    @Test
    @DisplayName("a refusal through a trusted proxy is counted under the address the proxy forwarded for; one a caller "
            + "wrote on a direct connection is ignored (M1 final review)")
    void refusalsCountedUnderTheCallersAddress() throws Exception {
        MockMvc mvc = mvc();
        mvc.perform(get(MODE).header("X-Forwarded-For", "203.0.113.9")).andExpect(status().isUnauthorized());
        mvc.perform(from(get(MODE), "198.51.100.4").header("X-Forwarded-For", "203.0.113.9"))
                .andExpect(status().isUnauthorized());
        bean(AdminRefusalRecorder.class).writeAll();
        GatewayAuditService audit = bean(GatewayAuditService.class);
        verify(audit).auditAdminCallRefused(eq("NO_TOKEN"), anyString(), eq("203.0.113.9"), any(), eq(1), isNull());
        verify(audit).auditAdminCallRefused(eq("NO_TOKEN"), anyString(), eq("198.51.100.4"), any(), eq(1), isNull());
    }

    // ---- run reports (step 10)

    private static final String RUNS = "/api/admin/intent/runs";
    private static final java.util.UUID RUN_ID = java.util.UUID.fromString("5f0c2a64-9d1e-4b7a-8c3f-2e6d1a9b7c40");

    private static com.ws.wsAgenticSecurityGateway.intent.run.IntentRunEntity run() {
        return com.ws.wsAgenticSecurityGateway.intent.run.IntentRunEntity.builder().id(RUN_ID)
                .wsTenantName(TestTokens.TENANT).origin("CONSOLE").ownerSub("person-sub").ownerUsername("person")
                .frontDoorAzp("agent-console").turnId("turn-1")
                .startedAt(java.time.LocalDateTime.parse("2026-12-13T00:00:00"))
                .lastActivityAt(java.time.LocalDateTime.parse("2026-12-13T00:01:00")).modeAtStart("ON").build();
    }

    private com.ws.wsAgenticSecurityGateway.intent.report.RunReportService reports() {
        return bean(com.ws.wsAgenticSecurityGateway.intent.report.RunReportService.class);
    }

    @Test
    @DisplayName("run reports need a gateway admin: without a sign-in nothing is read and nothing is recorded")
    void runReportsNeedTheAdmin() throws Exception {
        MockMvc mvc = mvc();
        for (String path : new String[]{RUNS, RUNS + "/cards", RUNS + "/" + RUN_ID, RUNS + "/" + RUN_ID + "/export"}) {
            mvc.perform(get(path)).andExpect(status().isUnauthorized());
        }
        org.mockito.Mockito.verifyNoInteractions(reports());
        org.mockito.Mockito.verifyNoInteractions(bean(com.ws.wsAgenticSecurityGateway.intent.report.CardCounts.class));
        verify(bean(GatewayAuditService.class), never()).recordRunReportAccess(any(), any(), any(), any(), any(), any());
    }

    @Test
    @DisplayName("opening a report records the view first, as the signed-in admin of the token's tenant, then answers, "
            + "not to be stored; a tenant header naming another tenant is refused before anything is read or recorded")
    void reportViewRecordedFirst() throws Exception {
        MockMvc mvc = mvc();
        when(reports().find(TestTokens.TENANT, RUN_ID)).thenReturn(java.util.Optional.of(run()));
        when(reports().report(any())).thenReturn(new java.util.LinkedHashMap<>(Map.of("steps", List.of())));
        mvc.perform(bearer(get(RUNS + "/" + RUN_ID), admin()).header("X-WS-Tenant", "another-tenant"))
                .andExpect(status().isForbidden());
        org.mockito.Mockito.verifyNoInteractions(reports());
        verify(bean(GatewayAuditService.class), never()).recordRunReportAccess(any(), any(), any(), any(), any(), any());
        when(reports().canEnd(any())).thenReturn(true);
        mvc.perform(bearer(get(RUNS + "/" + RUN_ID), admin()).header("X-Request-Id", "req-view-1"))
                .andExpect(status().isOk())
                .andExpect(header().string("Cache-Control", "no-store"))
                .andExpect(jsonPath("$.steps").isArray())
                .andExpect(jsonPath("$.canEnd").value(true));
        org.mockito.InOrder order = inOrder(bean(GatewayAuditService.class), reports());
        order.verify(bean(GatewayAuditService.class)).recordRunReportAccess(
                com.ws.wsAgenticSecurityGateway.audit.constants.AuditEventType.INTENT_RUN_REPORT_VIEWED,
                TestTokens.TENANT, RUN_ID, TestTokens.SUB, "gw-admin", "req-view-1");
        order.verify(reports()).report(any());
    }

    @Test
    @DisplayName("when the view can't be recorded, the report isn't shown (503)")
    void reportViewNotRecorded() throws Exception {
        MockMvc mvc = mvc();
        when(reports().find(TestTokens.TENANT, RUN_ID)).thenReturn(java.util.Optional.of(run()));
        doThrow(new IllegalStateException("database down")).when(bean(GatewayAuditService.class))
                .recordRunReportAccess(any(), any(), any(), any(), any(), any());
        mvc.perform(bearer(get(RUNS + "/" + RUN_ID), admin()))
                .andExpect(status().isServiceUnavailable())
                .andExpect(jsonPath("$.error").value(
                        "This report can't be shown right now because the view couldn't be recorded."));
        verify(reports(), never()).report(any());
    }

    @Test
    @DisplayName("another tenant's run, or a reference of another shape, is not found, and nothing is recorded")
    void reportNotFound() throws Exception {
        MockMvc mvc = mvc();
        when(reports().find(TestTokens.TENANT, RUN_ID)).thenReturn(java.util.Optional.empty());
        for (String ref : new String[]{RUN_ID.toString(), "not-a-run", "5F0C2A64-9D1E-4B7A-8C3F-2E6D1A9B7C40"}) {
            mvc.perform(bearer(get(RUNS + "/" + ref), admin()))
                    .andExpect(status().isNotFound())
                    .andExpect(jsonPath("$.error").value("There is no run with that reference in this tenant."));
        }
        verify(bean(GatewayAuditService.class), never()).recordRunReportAccess(any(), any(), any(), any(), any(), any());
    }

    @Test
    @DisplayName("saving a report records the save first, then sends a file headed with the run, the tenant, the "
            + "admin and the time; the dashboard can read the file's name")
    void reportSavedAsFile() throws Exception {
        MockMvc mvc = mvc();
        when(reports().find(TestTokens.TENANT, RUN_ID)).thenReturn(java.util.Optional.of(run()));
        when(reports().report(any())).thenReturn(new java.util.LinkedHashMap<>(Map.of("format", "ws-run-report-v1",
                "steps", List.of())));
        mvc.perform(bearer(get(RUNS + "/" + RUN_ID + "/export"), admin()).header("Origin", DASHBOARD))
                .andExpect(status().isOk())
                .andExpect(header().string("Content-Disposition", "attachment; filename=\"run-report-5f0c2a64.json\""))
                .andExpect(header().string("Access-Control-Expose-Headers", containsString("Content-Disposition")))
                .andExpect(header().string("Cache-Control", "no-store"))
                .andExpect(jsonPath("$.format").value("ws-run-report-v1"))
                .andExpect(jsonPath("$.saved.run").value(RUN_ID.toString()))
                .andExpect(jsonPath("$.saved.tenant").value(TestTokens.TENANT))
                .andExpect(jsonPath("$.saved.savedBy").value("gw-admin"))
                .andExpect(jsonPath("$.saved.savedAt").isString())
                .andExpect(jsonPath("$.canEnd").doesNotExist()) // step 13: a page hint, never in the saved record
                .andExpect(jsonPath("$.signature.alg").value("ES256")) // step 57: signed
                .andExpect(jsonPath("$.signature.kid").value("ek-test"));
        org.mockito.InOrder order = inOrder(bean(GatewayAuditService.class), reports());
        order.verify(bean(GatewayAuditService.class)).recordRunReportAccess(
                eq(com.ws.wsAgenticSecurityGateway.audit.constants.AuditEventType.INTENT_RUN_REPORT_SAVED),
                eq(TestTokens.TENANT), eq(RUN_ID), eq(TestTokens.SUB), eq("gw-admin"), anyString());
        order.verify(reports()).report(any());
    }

    @Test
    @DisplayName("when the save can't be recorded, no file is sent (503)")
    void reportSaveNotRecorded() throws Exception {
        MockMvc mvc = mvc();
        when(reports().find(TestTokens.TENANT, RUN_ID)).thenReturn(java.util.Optional.of(run()));
        doThrow(new IllegalStateException("database down")).when(bean(GatewayAuditService.class))
                .recordRunReportAccess(any(), any(), any(), any(), any(), any());
        mvc.perform(bearer(get(RUNS + "/" + RUN_ID + "/export"), admin()))
                .andExpect(status().isServiceUnavailable())
                .andExpect(header().doesNotExist("Content-Disposition"))
                .andExpect(jsonPath("$.error").value(
                        "This report can't be saved right now because the save couldn't be recorded."));
        verify(reports(), never()).report(any());
    }

    @Test
    @DisplayName("build order step 22: a run is found by a reference in the token's tenant; a reference that isn't one "
            + "is refused before anything is read, and one that matches nothing says so")
    void findRun() throws Exception {
        MockMvc mvc = mvc();
        when(reports().findByReference(TestTokens.TENANT, "trace-abc")).thenReturn(List.of(Map.of("id", "r-1")));
        when(reports().findByReference(TestTokens.TENANT, "trace-none")).thenReturn(List.of());
        mvc.perform(bearer(get(RUNS + "/find").param("ref", "trace-abc"), admin()))
                .andExpect(status().isOk())
                .andExpect(header().string("Cache-Control", "no-store"))
                .andExpect(jsonPath("$.runs[0].id").value("r-1"));
        mvc.perform(bearer(get(RUNS + "/find").param("ref", "trace-none"), admin()))
                .andExpect(status().isNotFound())
                .andExpect(jsonPath("$.error").value("No run in this tenant matches that id. Paste a run id, or a "
                        + "trace id or correlation id from the Audit Log."));
        for (String bad : new String[]{"", "a trace", "x".repeat(129), "-leading", "semi;colon"}) {
            mvc.perform(bearer(get(RUNS + "/find").param("ref", bad), admin()))
                    .andExpect(status().isBadRequest());
        }
        mvc.perform(bearer(get(RUNS + "/find"), admin())).andExpect(status().isBadRequest());
        mvc.perform(bearer(get(RUNS + "/find").param("ref", "trace-abc"), admin())
                        .header("X-WS-Tenant", "another-tenant"))
                .andExpect(status().isForbidden());
        verify(reports(), times(1)).findByReference(eq(TestTokens.TENANT), eq("trace-abc"));
        verify(reports(), never()).findByReference(eq("another-tenant"), any());
    }

    @Test
    @DisplayName("the run list is read in the token's tenant, a page at a time; another tenant's header, bad ranges, page "
            + "sizes, door names and cursors are refused before anything is read")
    void runList() throws Exception {
        MockMvc mvc = mvc();
        when(reports().page(eq(TestTokens.TENANT), any(), any(), any(), anyInt(), any()))
                .thenReturn(Map.of("runs", List.of(), "next", "x"));
        mvc.perform(bearer(get(RUNS), admin()).header("X-WS-Tenant", "another-tenant"))
                .andExpect(status().isForbidden());
        mvc.perform(bearer(get(RUNS), admin()))
                .andExpect(status().isOk())
                .andExpect(header().string("Cache-Control", "no-store"))
                .andExpect(jsonPath("$.runs").isArray());
        verify(reports()).page(eq(TestTokens.TENANT), any(), any(),
                eq(com.ws.wsAgenticSecurityGateway.intent.report.RunFilter.NONE), eq(25), eq(null));
        String[][] bad = {{"limit", "0"}, {"limit", "101"}, {"limit", "ten"}, {"from", "yesterday"},
                {"before", "not-a-cursor"}, {"door", "a door"}, {"state", "sometimes"}, {"outcome", "everything"},
                {"person", "x".repeat(201)}, {"agent", "line\nbreak"}};
        for (String[] q : bad) {
            mvc.perform(bearer(get(RUNS).param(q[0], q[1]), admin()))
                    .andExpect(status().isBadRequest());
        }
        mvc.perform(bearer(get(RUNS).param("from", "2026-12-13T00:00:00Z").param("to", "2026-12-12T00:00:00Z"),
                admin())).andExpect(status().isBadRequest());
        mvc.perform(bearer(get(RUNS).param("from", "2026-01-01T00:00:00Z").param("to", "2026-12-12T00:00:00Z"),
                admin())).andExpect(status().isBadRequest());
        verify(reports(), times(1)).page(any(), any(), any(), any(), anyInt(), any());
    }

    @Test
    @DisplayName("build order step 115: the cards of the run list's requests are counted in the token's tenant, over "
            + "the list's own range and filters; what the list refuses is refused here too, before anything is read")
    void runCards() throws Exception {
        MockMvc mvc = mvc();
        com.ws.wsAgenticSecurityGateway.intent.report.CardCounts counts =
                bean(com.ws.wsAgenticSecurityGateway.intent.report.CardCounts.class);
        when(counts.summary(eq(TestTokens.TENANT), any(), any(), any())).thenReturn(Map.of("total",
                Map.of("cards", 4)));
        mvc.perform(bearer(get(RUNS + "/cards"), admin()).header("X-WS-Tenant", "another-tenant"))
                .andExpect(status().isForbidden());
        mvc.perform(bearer(get(RUNS + "/cards").param("from", "2026-12-12T00:00:00Z")
                        .param("to", "2026-12-13T00:00:00Z").param("door", "support-desk").param("outcome", "asked"),
                        admin()))
                .andExpect(status().isOk())
                .andExpect(header().string("Cache-Control", "no-store"))
                .andExpect(jsonPath("$.total.cards").value(4));
        verify(counts).summary(TestTokens.TENANT, java.time.LocalDateTime.parse("2026-12-12T00:00:00"),
                java.time.LocalDateTime.parse("2026-12-13T00:00:00"), com.ws.wsAgenticSecurityGateway.intent.report
                        .RunFilter.of("support-desk", null, null, null, null, "asked").orElseThrow());
        String[][] bad = {{"from", "yesterday"}, {"door", "a door"}, {"state", "sometimes"},
                {"outcome", "everything"}, {"conversation", "has space"}};
        for (String[] q : bad) {
            mvc.perform(bearer(get(RUNS + "/cards").param(q[0], q[1]), admin())).andExpect(status().isBadRequest());
        }
        mvc.perform(bearer(get(RUNS + "/cards").param("from", "2026-01-01T00:00:00Z")
                .param("to", "2026-12-12T00:00:00Z"), admin())).andExpect(status().isBadRequest());
        verify(counts, times(1)).summary(any(), any(), any(), any());
        org.mockito.Mockito.verifyNoInteractions(reports()); // a count opens no report, so no view is recorded
    }
}
