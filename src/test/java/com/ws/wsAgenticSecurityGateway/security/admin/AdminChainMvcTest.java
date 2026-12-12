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
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.containsString;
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
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * The admin sign-in in the real Spring Security and MVC chain (M0b, step 8): the intent setting's routes, sign-in
 * settings changes and people changes need a gateway admin of the request's tenant with an active account; changes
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
            Probe.class})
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

        @Bean
        GatewayAuditService gatewayAuditService() {
            return mock(GatewayAuditService.class);
        }

        @Bean
        AdminRefusalRecorder adminRefusalRecorder(GatewayAuditService audit) {
            return new AdminRefusalRecorder(audit);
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
    @DisplayName("an admin whose account is pending or blocked anywhere, in any tenant: 403")
    void accountNotActive() throws Exception {
        MockMvc mvc = mvc();
        GatewayHumanUserRepository people = bean(GatewayHumanUserRepository.class);
        for (List<String> statuses : List.of(List.of("PENDING"), List.of("BLOCKED"), List.of("ACTIVE", "BLOCKED"))) {
            when(people.findStatusesByIdpSubject(TestTokens.SUB)).thenReturn(statuses);
            mvc.perform(bearer(get(MODE), admin()))
                    .andExpect(status().isForbidden())
                    .andExpect(jsonPath("$.error").value(AdminRefusal.ACCOUNT_NOT_ACTIVE.message()));
        }
        verify(bean(IntentModeService.class), never()).current(anyString());
    }

    @Test
    @DisplayName("an active account, or no record at all yet: allowed; the account can't be read: 503, not allowed")
    void accountActive() throws Exception {
        MockMvc mvc = mvc();
        GatewayHumanUserRepository people = bean(GatewayHumanUserRepository.class);
        for (List<String> statuses : List.of(List.<String>of(), List.of("ACTIVE"), List.of("ACTIVE", "active"))) {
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
        mvc.perform(bearer(put("/api/admin/intent/probe"), admin()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.actor").value("gw-admin"));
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
    @DisplayName("sign-in settings changes and people changes need the admin; their reads are unchanged")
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
        mvc.perform(get("/api/admin/human-users").header("X-WS-Tenant", "t1")).andExpect(status().isOk());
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
}
