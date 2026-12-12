package com.ws.wsAgenticSecurityGateway.intent.mode;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.ws.ThrowawayDatabaseTest;
import com.ws.wsAgenticSecurityGateway.audit.constants.AuditEventType;
import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.authConfig.entity.GatewayAuthConfigEntity;
import com.ws.wsAgenticSecurityGateway.authConfig.repository.GatewayAuthConfigRepository;
import com.ws.wsAgenticSecurityGateway.intent.IntentProperties;
import com.ws.wsAgenticSecurityGateway.security.IssuerTenants;
import com.ws.wsAgenticSecurityGateway.security.admin.IssuerVerifiers;
import com.ws.wsAgenticSecurityGateway.security.admin.TestTokens;
import jakarta.servlet.Filter;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.mock.mockito.MockBean;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.web.context.WebApplicationContext;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * The switch, in the whole running gateway on a fresh database (M0b, step 9): a signed-in admin flips their tenant On,
 * Watch only, Off and On again through the real admin chain, each time sending back the version they read. Each change
 * counts from the very next step on this gateway, and on another gateway sharing the database from its next refresh;
 * each writes one history entry and one audit record; a change made from an old reading is refused; nothing restarts.
 *
 * <p>The person's own sign-in isn't touched by any of this (the switch is per tenant, in the database); that the
 * console keeps working across the switches is checked live, with a real sign-in.
 */
@ThrowawayDatabaseTest
class IntentModeLiveSwitchTest {

    private static final String MODE = "/api/admin/intent/mode";

    @MockBean
    private IssuerVerifiers verifiers;

    @Autowired
    private WebApplicationContext web;

    @Autowired
    private IntentModeService service;

    @Autowired
    private IntentModeSource stepSource;

    @Autowired
    private IntentModeRepository modes;

    @Autowired
    private IntentModeChangeRepository history;

    @Autowired
    private GatewayAuthConfigRepository authConfigs;

    @Autowired
    private IssuerTenants issuerTenants;

    @Autowired
    private PlatformTransactionManager transactionManager;

    @Autowired
    private IntentProperties properties;

    @Autowired
    private GatewayAuditService audit;

    @Autowired
    private JdbcTemplate jdbc;

    @Autowired
    private ObjectMapper json;

    private final String tenant = "throwaway-switch-" + UUID.randomUUID();
    private final List<UUID> links = new ArrayList<>();
    private MockMvc mvc;

    @BeforeEach
    void setUp() {
        when(verifiers.verifierFor(TestTokens.ISSUER)).thenReturn(TestTokens.verifier(TestTokens.KEY));
        links.add(authConfigs.save(GatewayAuthConfigEntity.builder().wsTenantName(tenant).authMode("oauth2")
                .issuerUri(TestTokens.ISSUER).jwksUri(TestTokens.ISSUER + "/certs").enabled(true).build()).getId());
        issuerTenants.invalidate();
        assertThat(issuerTenants.tenantOf(TestTokens.ISSUER)).isEqualTo(tenant);
        mvc = MockMvcBuilders.webAppContextSetup(web)
                .addFilters(web.getBean("springSecurityFilterChain", Filter.class)).build();
    }

    @AfterEach
    void tearDown() {
        links.forEach(authConfigs::deleteById);
        issuerTenants.invalidate();
    }

    private static String admin() {
        return "Bearer " + TestTokens.sign(TestTokens.admin(Instant.now()));
    }

    private JsonNode read() throws Exception {
        MvcResult result = mvc.perform(get(MODE).header("Authorization", admin()))
                .andExpect(status().isOk()).andReturn();
        return json.readTree(result.getResponse().getContentAsString());
    }

    /** Switches to {@code state} from the version just read; answers with the new version. */
    private long flip(String state, long readVersion, IntentModeService otherGateway) throws Exception {
        long next = readVersion + 1;
        mvc.perform(put(MODE).header("Authorization", admin()).header("If-Match", "\"v" + readVersion + "\"")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"state\":\"" + state + "\",\"reason\":\"live switch test, step to " + state
                                + "\"}"))
                .andExpect(status().isOk())
                .andExpect(header().string("ETag", "\"v" + next + "\""))
                .andExpect(jsonPath("$.state").value(state))
                .andExpect(jsonPath("$.changedBy").value("gw-admin"));
        IntentMode mode = IntentMode.parse(state).orElseThrow();
        assertThat(stepSource.modeFor(tenant)).as("the very next step here, with no refresh")
                .isEqualTo(new StepMode(tenant, mode, next, StepMode.Source.STORED));
        assertThat(otherGateway.modeFor(tenant).version()).as("another gateway, before its refresh")
                .isLessThan(next);
        otherGateway.refresh();
        assertThat(otherGateway.modeFor(tenant)).as("another gateway, after one refresh")
                .isEqualTo(new StepMode(tenant, mode, next, StepMode.Source.STORED));
        return next;
    }

    @Test
    @DisplayName("an admin flips On, Watch only, Off and On in the running gateway: each counts from the next step "
            + "here and after one refresh elsewhere, with one history entry and one audit record each")
    void switchLive() throws Exception {
        assertThat(stepSource).as("steps read the same states the admin changes").isSameAs(service);
        IntentModeService otherGateway = new IntentModeService(properties, modes, history, issuerTenants, audit,
                transactionManager, event -> { });
        otherGateway.afterSingletonsInstantiated();

        JsonNode first = read();
        assertThat(first.get("version").asLong()).isZero();
        assertThat(first.get("state").asText()).isEqualTo(properties.startingModeValue().wire());

        // from the starting state (Off in this test setup) to On, Watch only, Off and back to On
        long v = 0;
        for (String state : List.of(properties.startingModeValue() == IntentMode.ON ? "watch" : "on", "watch", "off",
                "on")) {
            if (state.equals(stepSource.modeFor(tenant).mode().wire())) {
                continue;
            }
            v = flip(state, v, otherGateway);
        }
        assertThat(v).isGreaterThanOrEqualTo(3L);

        // a change made from an old reading is refused, and the answer is the setting now
        mvc.perform(put(MODE).header("Authorization", admin()).header("If-Match", "\"v" + (v - 1) + "\"")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"state\":\"off\",\"reason\":\"from a stale page, must be refused\"}"))
                .andExpect(status().isPreconditionFailed())
                .andExpect(header().string("ETag", "\"v" + v + "\""))
                .andExpect(jsonPath("$.current.version").value(v));
        assertThat(stepSource.modeFor(tenant).version()).isEqualTo(v);

        // one history entry per change, newest first, and the stored row agrees with the latest
        JsonNode page = json.readTree(mvc.perform(get(MODE + "/history").param("limit", "20")
                        .header("Authorization", admin()))
                .andExpect(status().isOk()).andReturn().getResponse().getContentAsString());
        List<Long> versions = new ArrayList<>();
        page.get("entries").forEach(e -> versions.add(e.get("version").asLong()));
        List<Long> expected = new ArrayList<>();
        for (long i = v; i >= 0; i--) {
            expected.add(i);
        }
        assertThat(versions).isEqualTo(expected);
        assertThat(page.get("entries").get(versions.size() - 1).get("kind").asText()).isEqualTo("SEED");
        assertThat(jdbc.queryForObject("select count(*) from ws_agentic_security.intent_mode_change "
                + "where ws_tenant_name = ? and kind = 'ADMIN'", Long.class, tenant)).isEqualTo(v);
        IntentModeEntity row = modes.findById(tenant).orElseThrow();
        assertThat(row.getVersion()).isEqualTo(v);
        assertThat(row.getMode()).isEqualTo("ON");
        service.refresh();
        assertThat(read().get("flags")).isEmpty();

        // the audit trail mirrors each change (written in the background)
        long deadline = System.nanoTime() + Duration.ofSeconds(10).toNanos();
        long mirrored = 0;
        while (System.nanoTime() < deadline) {
            mirrored = jdbc.queryForObject("select count(*) from ws_agentic_security.gateway_audit_log "
                    + "where ws_tenant_name = ? and event_type = ?", Long.class, tenant,
                    AuditEventType.INTENT_MODE_CHANGED.name());
            if (mirrored >= v) {
                break;
            }
            Thread.sleep(100);
        }
        assertThat(mirrored).isEqualTo(v);
    }
}
