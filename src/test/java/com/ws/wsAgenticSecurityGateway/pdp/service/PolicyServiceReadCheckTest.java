package com.ws.wsAgenticSecurityGateway.pdp.service;

import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.common.context.TenantContext;
import com.ws.wsAgenticSecurityGateway.intent.model.IntentFacts;
import com.ws.wsAgenticSecurityGateway.intent.service.IntentRuleSet;
import com.ws.wsAgenticSecurityGateway.pdp.dto.PolicyDto;
import com.ws.wsAgenticSecurityGateway.pdp.dto.PolicyEvaluationRequest;
import com.ws.wsAgenticSecurityGateway.pdp.entity.GatewayPolicyEntity;
import com.ws.wsAgenticSecurityGateway.pdp.repository.GatewayPolicyRepository;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.slf4j.LoggerFactory;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

import static com.ws.wsAgenticSecurityGateway.pdp.service.CedarPolicyEngine.RuleView.WITHOUT_INTENT;
import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Policies are checked when saved (engine plan M1, item 7): a refused save names every problem and is recorded as a
 * failed validation; the stored effect comes from the text; a stored policy that fails can't be changed or switched
 * on until it is fixed, but can always be switched off; and one the engine reads as a permit grants nothing, live and
 * in dry runs, while one it reads as a forbid keeps blocking (D25).
 */
class PolicyServiceReadCheckTest {

    private static final String TENANT = "amitdev.local";

    private static final String GOOD_PERMIT = "@id(\"advisor-quote\")\npermit(principal == Agent::\"advisor\", "
            + "action == Action::\"toolCall\", resource == Tool::\"alphavantage_GLOBAL_QUOTE\");";
    /** Read by the engine as a permit for everything (it finds the effect word in the id first): refused by R2. */
    private static final String BAD_PERMIT = "@id(\"permit-everything\") forbid(principal, action, resource);";
    /** Read by the engine as a forbid on the agent's order tool; refused only for the capital letter (R21). */
    private static final String BAD_FORBID = "Forbid(principal == Agent::\"advisor\", action == Action::\"toolCall\", "
            + "resource == Tool::\"broker_place_order\");";

    private final GatewayPolicyRepository repository = mock(GatewayPolicyRepository.class);
    private final CedarPolicyEngine engine = new CedarPolicyEngine();
    private final GatewayAuditService audit = mock(GatewayAuditService.class);
    private final PolicyService service = new PolicyService(repository, engine, audit, false);
    private ListAppender<ILoggingEvent> logs;

    @BeforeEach
    void setUp() {
        logs = new ListAppender<>();
        logs.start();
        ((Logger) LoggerFactory.getLogger(PolicyService.class)).addAppender(logs);
        service.setSystemRules(new IntentRuleSet(engine));
        service.setPolicyValueNames(List.of(IntentFacts::names));
        when(repository.save(any(GatewayPolicyEntity.class))).thenAnswer(inv -> inv.getArgument(0));
        when(repository.findByPolicyNameAndWsTenantName(anyString(), anyString())).thenReturn(Optional.empty());
        when(repository.findByCedarPolicyIdAndWsTenantName(anyString(), anyString())).thenReturn(Optional.empty());
        TenantContext.set(TENANT);
    }

    @AfterEach
    void tearDown() {
        ((Logger) LoggerFactory.getLogger(PolicyService.class)).detachAppender(logs);
        TenantContext.clear();
    }

    private void stored(GatewayPolicyEntity... rows) {
        List<GatewayPolicyEntity> all = List.of(rows);
        List<GatewayPolicyEntity> on = all.stream().filter(p -> Boolean.TRUE.equals(p.getEnabled())).toList();
        when(repository.findDistinctWsTenantName()).thenReturn(List.of(TENANT));
        when(repository.findAll()).thenReturn(all);
        when(repository.findAllByWsTenantName(TENANT)).thenReturn(all);
        when(repository.findByEnabledTrueOrderByPriorityAsc()).thenReturn(on);
        when(repository.findByEnabledTrueAndWsTenantNameOrderByPriorityAsc(TENANT)).thenReturn(on);
        for (GatewayPolicyEntity p : all) {
            when(repository.findByIdAndWsTenantName(eq(p.getId()), eq(TENANT))).thenReturn(Optional.of(p));
        }
    }

    private static GatewayPolicyEntity row(String name, String text, boolean enabled) {
        return GatewayPolicyEntity.builder().id(UUID.randomUUID()).wsTenantName(TENANT).policyName(name)
                .cedarPolicyId(CedarPolicyEngine.reportedId(text, name)).policyText(text).effect("PERMIT")
                .enabled(enabled).priority(100).source("MANUAL").build();
    }

    private static PolicyDto dto(String name, String text) {
        PolicyDto dto = new PolicyDto();
        dto.setPolicyName(name);
        dto.setPolicyText(text);
        return dto;
    }

    private static PolicyEvaluationRequest step(String tool) {
        PolicyEvaluationRequest req = PolicyEvaluationRequest.builder()
                .agentName("advisor").action("toolCall").resourceName(tool).resourceType("TOOL").build();
        req.setActChain(List.of(
                Map.of("type", "human", "id", "sarah", "verified", true),
                Map.of("type", "agent", "id", "advisor", "verified", true)));
        return req;
    }

    // ── Saves ──────────────────────────────────────────────────────────────────────────────────────────────

    @Test
    @DisplayName("create refuses with every problem, records one failed validation, and saves nothing")
    void createRefused() {
        stored();
        String text = "permit(principal, action, resource) when { context.hourr > 9 && principal.rol == \"x\" };";
        PolicyService.PolicyCreationResult r = service.createPolicy(dto("two-typos", text));

        assertThat(r.success()).isFalse();
        assertThat(r.problems()).extracting(PolicyReadCheck.Problem::part)
                .containsExactly("context.hourr", "principal.rol");
        assertThat(r.error()).isEqualTo(r.problems().get(0).message()).endsWith("Did you mean \"context.hour\"?");
        verify(audit).auditPdpPolicyValidated(text, false, r.error());
        verify(repository, never()).save(any(GatewayPolicyEntity.class));
    }

    @Test
    @DisplayName("the stored effect comes from the text, whatever the request says")
    void effectFromText() {
        stored();
        PolicyDto dto = dto("no-nhi", "forbid(principal, action, resource) when { context.rootType == \"nhi\" };");
        dto.setEffect("PERMIT");
        PolicyService.PolicyCreationResult r = service.createPolicy(dto);
        assertThat(r.success()).isTrue();
        assertThat(r.policy().getEffect()).isEqualTo("FORBID");
        assertThat(PolicyService.effectOf(GOOD_PERMIT)).isEqualTo("PERMIT");
    }

    @Test
    @DisplayName("the tenant's own attributes and the request values are known names; a switched-off one is named")
    void names() {
        CustomAttributeService attributes = mock(CustomAttributeService.class);
        when(attributes.namesForTenant(TENANT)).thenReturn(new PolicyReadCheck.Names(Set.of("riskScore"), Set.of("region")));
        service.setCustomAttributeService(attributes);
        stored();

        assertThat(service.readCheck("permit(principal, action, resource) when { context.riskScore > 50 };", TENANT))
                .isEmpty();
        assertThat(service.readCheck("permit(principal, action, resource) when { context.intentSendNotAsked == false };",
                TENANT)).isEmpty();
        assertThat(PolicyReadCheck.firstMessage(service.readCheck(
                "permit(principal, action, resource) when { context.region == \"eu\" };", TENANT)))
                .isEqualTo("The custom attribute \"region\" is switched off, so no step gets its value and this "
                        + "condition could never be checked. Switch it on first.");
        assertThat(service.namesRequestValues("permit(principal, action, resource) when { context.intentOn == true };"))
                .isTrue();
        assertThat(service.namesRequestValues(GOOD_PERMIT)).isFalse();
    }

    @Test
    @DisplayName("an edit's new text must pass, with the plain message")
    void updateNewText() {
        GatewayPolicyEntity good = row("advisor-quote", GOOD_PERMIT, true);
        stored(good);
        PolicyService.PolicyCreationResult r = service.updatePolicy(good.getId(), dto(null, BAD_PERMIT));
        assertThat(r.success()).isFalse();
        assertThat(r.error()).isEqualTo(PolicyReadCheck.R2);
        assertThat(good.getPolicyText()).isEqualTo(GOOD_PERMIT);
    }

    @Test
    @DisplayName("an edit refused for another policy's @id changes nothing: not its name, words, text or id")
    void refusedEditChangesNothing() {
        GatewayPolicyEntity mine = row("advisor-quote", GOOD_PERMIT, true);
        mine.setDescription("as it was");
        GatewayPolicyEntity theirs = row("their-policy",
                "@id(\"taken-id\") forbid(principal, action, resource) when { context.hour > 22 };", true);
        stored(mine, theirs);
        when(repository.findByCedarPolicyIdAndWsTenantName("taken-id", TENANT)).thenReturn(Optional.of(theirs));
        String before = mine.toString();

        PolicyDto edit = dto("renamed", "@id(\"taken-id\")\npermit(principal == Agent::\"advisor\", "
                + "action == Action::\"toolCall\", resource == Tool::\"alphavantage_GLOBAL_QUOTE\");");
        edit.setDescription("new words");
        edit.setPriority(5);
        PolicyService.PolicyCreationResult r = service.updatePolicy(mine.getId(), edit);
        assertThat(r.success()).isFalse();
        assertThat(r.error()).isEqualTo("Policy id 'taken-id' is already used by policy 'their-policy'. Give this "
                + "policy a unique @id.");
        assertThat(mine.toString()).as("the stored policy as it was").isEqualTo(before);
        verify(repository, never()).save(any(GatewayPolicyEntity.class));
    }

    @Test
    @DisplayName("a switched-on failing policy: other edits are refused (E2), switching on an off one too (E1)")
    void storedFailingPolicy() {
        GatewayPolicyEntity on = row("bad-forbid", BAD_FORBID, true);
        GatewayPolicyEntity off = row("bad-permit", BAD_PERMIT, false);
        stored(on, off);

        PolicyDto describe = new PolicyDto();
        describe.setDescription("new words");
        PolicyService.PolicyCreationResult r = service.updatePolicy(on.getId(), describe);
        assertThat(r.error()).isEqualTo(PolicyService.E2 + " Write \"Forbid\" in lower case.");
        assertThat(r.problems()).hasSize(1);

        PolicyDto switchOn = new PolicyDto();
        switchOn.setEnabled(true);
        assertThat(service.updatePolicy(off.getId(), switchOn).error()).isEqualTo(PolicyService.E1 + " " + PolicyReadCheck.R2);

        PolicyService.ToggleResult t = service.toggleEnabled(off.getId());
        assertThat(t.policy()).isNull();
        assertThat(t.error()).isEqualTo(PolicyService.E1 + " " + PolicyReadCheck.R2);
        assertThat(t.problems()).hasSize(1);
        assertThat(off.getEnabled()).isFalse();
        verify(repository, never()).save(any(GatewayPolicyEntity.class));
    }

    @Test
    @DisplayName("the edit form sends the stored text back with every save: that text isn't new")
    void editFormResendsText() {
        GatewayPolicyEntity on = row("bad-forbid", BAD_FORBID, true);
        GatewayPolicyEntity off = row("bad-permit", BAD_PERMIT, false);
        stored(on, off);

        PolicyDto sameOn = new PolicyDto();
        sameOn.setPolicyText("\n" + BAD_FORBID + "  ");
        sameOn.setDescription("new words");
        assertThat(service.updatePolicy(on.getId(), sameOn).error())
                .isEqualTo(PolicyService.E2 + " Write \"Forbid\" in lower case.");

        PolicyDto sameOff = new PolicyDto();
        sameOff.setPolicyText(BAD_PERMIT.strip());
        sameOff.setDescription("still off");
        assertThat(service.updatePolicy(off.getId(), sameOff).success()).isTrue();
        assertThat(off.getDescription()).isEqualTo("still off");
        assertThat(off.getEnabled()).isFalse();

        PolicyDto sameSwitchedOff = new PolicyDto();
        sameSwitchedOff.setPolicyText(BAD_FORBID);
        sameSwitchedOff.setEnabled(false);
        assertThat(service.updatePolicy(on.getId(), sameSwitchedOff).success()).isTrue();
        assertThat(on.getEnabled()).isFalse();

        PolicyDto changed = new PolicyDto();
        changed.setPolicyText(BAD_PERMIT + " ");
        changed.setEnabled(false);
        assertThat(service.updatePolicy(on.getId(), changed).error()).isEqualTo(PolicyReadCheck.R2);
    }

    @Test
    @DisplayName("switching off is never refused, by an edit or by the switch")
    void switchingOff() {
        GatewayPolicyEntity a = row("bad-forbid", BAD_FORBID, true);
        GatewayPolicyEntity b = row("bad-permit", BAD_PERMIT, true);
        stored(a, b);
        PolicyDto off = new PolicyDto();
        off.setEnabled(false);
        off.setDescription("off for now");
        assertThat(service.updatePolicy(a.getId(), off).success()).isTrue();
        assertThat(a.getEnabled()).isFalse();

        PolicyService.ToggleResult t = service.toggleEnabled(b.getId());
        assertThat(t.policy()).isSameAs(b);
        assertThat(b.getEnabled()).isFalse();
    }

    @Test
    @DisplayName("a system guardrail or another tenant's id is not found by the switch")
    void toggleNotFound() {
        GatewayPolicyEntity guardrail = row("deny-unverified-root",
                "forbid(principal, action, resource) when { context.rootVerified == false };", true);
        guardrail.setSource("DEFAULT");
        stored(guardrail);
        assertThat(service.toggleEnabled(guardrail.getId()).found()).isFalse();
        assertThat(service.toggleEnabled(UUID.randomUUID()).found()).isFalse();
    }

    // ── What the engine runs (D25) ───────────────────────────────────────────────────────────────────────

    @Test
    @DisplayName("a failing permit grants nothing and a failing forbid keeps blocking, live and in dry runs")
    void compilePath() {
        stored(row("advisor-quote", GOOD_PERMIT, true), row("bad-permit", BAD_PERMIT, true),
                row("bad-forbid", BAD_FORBID, true));
        service.onStartup();

        assertThat(engine.evaluate(TENANT, step("alphavantage_GLOBAL_QUOTE"), WITHOUT_INTENT, Instant.now())
                .getDecision()).isEqualTo("ALLOW");
        var other = engine.evaluate(TENANT, step("github_delete_file"), WITHOUT_INTENT, Instant.now());
        assertThat(other.getDecision()).as("the misread permit-everything grants nothing").isEqualTo("DENY");
        assertThat(other.getMatchedPolicies()).doesNotContain("permit-everything");
        var blocked = engine.evaluate(TENANT, step("broker_place_order"), WITHOUT_INTENT, Instant.now());
        assertThat(blocked.getDecision()).isEqualTo("DENY");
        assertThat(blocked.getMatchedPolicies()).contains("bad-forbid");

        assertThat(service.testDecision(step("github_delete_file"), null).getDecision()).isEqualTo("DENY");
        assertThat(service.testBaseline(step("github_delete_file"), null).getDecision()).isEqualTo("DENY");
        assertThat(service.testDecision(step("broker_place_order"), null).getMatchedPolicies()).contains("bad-forbid");
    }

    @Test
    @DisplayName("each failing row is flagged: its note by how the engine reads it, and the count in the stats")
    void flagged() {
        GatewayPolicyEntity permit = row("bad-permit", BAD_PERMIT, true);
        GatewayPolicyEntity forbid = row("bad-forbid", BAD_FORBID, true);
        GatewayPolicyEntity off = row("bad-off", BAD_FORBID, false);
        stored(row("advisor-quote", GOOD_PERMIT, true), permit, forbid, off);

        assertThat(PolicyService.rowNote(permit)).isEqualTo(PolicyService.NOTE_NOT_APPLIED);
        assertThat(PolicyService.rowNote(forbid)).isEqualTo(PolicyService.NOTE_STILL_BLOCKS);
        assertThat(PolicyService.rowNote(off)).isEqualTo(PolicyService.NOTE_OFF);
        assertThat(service.getStats()).containsEntry("policiesNeedingFix", 3L);
    }

    @Test
    @DisplayName("startup names every failing row once, enabled or not; a reload names one again only after its text "
            + "or state changed")
    void startupLog() {
        GatewayPolicyEntity permit = row("bad-permit", BAD_PERMIT, true);
        GatewayPolicyEntity forbid = row("bad-forbid", BAD_FORBID, true);
        GatewayPolicyEntity off = row("bad-off", BAD_PERMIT, false);
        stored(row("advisor-quote", GOOD_PERMIT, true), permit, forbid, off);
        TenantContext.clear();
        service.onStartup();

        List<String> lines = warnings();
        assertThat(lines).containsExactlyInAnyOrder(
                "Policy 'bad-permit' (tenant 'amitdev.local') has parts the gateway can't read: " + PolicyReadCheck.R2
                        + " The policy isn't applied until it's fixed.",
                "Policy 'bad-forbid' (tenant 'amitdev.local') has parts the gateway can't read: Write \"Forbid\" in "
                        + "lower case. The policy still blocks as it's read today and must be fixed before it is changed.",
                "Policy 'bad-off' (tenant 'amitdev.local') has parts the gateway can't read: " + PolicyReadCheck.R2
                        + " The policy is switched off and can't be switched on until it's fixed.");

        logs.list.clear();
        TenantContext.set(TENANT);
        service.reloadEngine();
        assertThat(warnings()).isEmpty();

        forbid.setPolicyText(BAD_FORBID + "\n// changed");
        service.reloadEngine();
        assertThat(warnings()).hasSize(1).allMatch(l -> l.startsWith("Policy 'bad-forbid'"));

        logs.list.clear();
        forbid.setEnabled(false);
        service.reloadEngine();
        assertThat(warnings()).hasSize(1).allMatch(l -> l.startsWith("Policy 'bad-forbid'")
                && l.endsWith("The policy is switched off and can't be switched on until it's fixed."));
    }

    private List<String> warnings() {
        List<String> out = new ArrayList<>();
        for (ILoggingEvent e : logs.list) {
            if (e.getFormattedMessage().contains("has parts the gateway can't read")) {
                out.add(e.getFormattedMessage());
            }
        }
        return out;
    }
}
