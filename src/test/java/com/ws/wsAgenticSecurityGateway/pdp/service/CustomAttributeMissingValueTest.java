package com.ws.wsAgenticSecurityGateway.pdp.service;

import com.ws.wsAgenticSecurityGateway.agentRegistry.service.AgentRegistryService;
import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.common.context.TenantContext;
import com.ws.wsAgenticSecurityGateway.pdp.dto.PolicyEvaluationRequest;
import com.ws.wsAgenticSecurityGateway.pdp.dto.PolicyEvaluationResult;
import com.ws.wsAgenticSecurityGateway.pdp.entity.GatewayCustomAttributeEntity;
import com.ws.wsAgenticSecurityGateway.pdp.entity.GatewayPolicyEntity;
import com.ws.wsAgenticSecurityGateway.pdp.repository.GatewayCustomAttributeRepository;
import com.ws.wsAgenticSecurityGateway.pdp.repository.GatewayPolicyRepository;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * A custom value the step doesn't have is left out, never made up (engine plan step 47, M6). Before, a header
 * attribute saved with an empty default read as empty text when the header was missing, and a yes/no attribute read
 * anything but "true" as false, so a forbid on such a value let the step through. Now the value is absent, and a policy
 * reading it couldn't be checked, so the step fails closed.
 */
class CustomAttributeMissingValueTest {

    private static final String TENANT = "tenant-a";

    private final GatewayCustomAttributeRepository repository = mock(GatewayCustomAttributeRepository.class);
    private final GatewayPolicyRepository policies = mock(GatewayPolicyRepository.class);

    @AfterEach
    void clearTenant() {
        TenantContext.clear();
    }

    private static GatewayCustomAttributeEntity header(String name, String type, String key, String fallback) {
        return GatewayCustomAttributeEntity.builder().id(UUID.randomUUID()).wsTenantName(TENANT).attributeName(name)
                .dataType(type).valueSource("HEADER").sourceKey(key).defaultValue(fallback).enabled(true).build();
    }

    /** The values for one step, from a fresh service (a service keeps a tenant's attributes for a while). */
    private Map<String, Object> resolve(Map<String, String> headers, GatewayCustomAttributeEntity... rows) {
        when(repository.findByEnabledTrueAndWsTenantNameOrderByAttributeNameAsc(TENANT)).thenReturn(List.of(rows));
        CustomAttributeService service = new CustomAttributeService(repository, mock(AgentRegistryService.class),
                mock(GatewayAuditService.class), mock(GatewayPolicyRepository.class));
        return service.resolveAttributes(TENANT, headers, Map.of(), "advisor");
    }

    @Test
    @DisplayName("no header and no default (an empty default is none), or a blank header: the value is left out")
    void missingLeftOut() {
        for (String noDefault : new String[]{null, "", "   "}) {
            GatewayCustomAttributeEntity region = header("region", "STRING", "X-Region", noDefault);
            assertThat(resolve(Map.of(), region)).as("default %s", noDefault).isEmpty();
            assertThat(resolve(Map.of("X-Region", "  "), region)).as("blank header").isEmpty();
            assertThat(resolve(Map.of("x-region", "eu"), region)).containsExactly(Map.entry("region", "eu"));
        }
        GatewayCustomAttributeEntity withDefault = header("region", "STRING", "X-Region", "eu");
        assertThat(resolve(Map.of(), withDefault)).containsExactly(Map.entry("region", "eu"));
        assertThat(resolve(Map.of("X-Region", ""), withDefault)).as("a blank header takes the default")
                .containsExactly(Map.entry("region", "eu"));
    }

    @Test
    @DisplayName("a value that doesn't fit the attribute's kind is no value, never false or text")
    void wrongKindLeftOut() {
        GatewayCustomAttributeEntity vip = header("vip", "BOOLEAN", "X-Vip", "");
        assertThat(resolve(Map.of("X-Vip", "TRUE"), vip)).containsExactly(Map.entry("vip", true));
        assertThat(resolve(Map.of("X-Vip", " false "), vip)).containsExactly(Map.entry("vip", false));
        assertThat(resolve(Map.of("X-Vip", "yes"), vip)).as("not true or false").isEmpty();
        assertThat(resolve(Map.of(), vip)).as("missing is never false").isEmpty();

        GatewayCustomAttributeEntity risk = header("riskScore", "INTEGER", "X-Risk", null);
        assertThat(resolve(Map.of("X-Risk", "42"), risk)).containsExactly(Map.entry("riskScore", 42L));
        assertThat(resolve(Map.of("X-Risk", "4x"), risk)).as("not a whole number").isEmpty();
        assertThat(resolve(Map.of("X-Risk", "99999999999999999999"), risk)).as("too big").isEmpty();

        assertThat(CustomAttributeService.coerce(" text kept as written ", "STRING")).isEqualTo(" text kept as written ");
        assertThat(CustomAttributeService.coerce(7L, "INTEGER")).isEqualTo(7L);
    }

    @Test
    @DisplayName("end to end: a forbid on a missing header value refuses the step; with the header it decides")
    void failsClosedEndToEnd() {
        GatewayCustomAttributeEntity region = header("region", "STRING", "X-Region", "");
        GatewayCustomAttributeEntity vip = header("vip", "BOOLEAN", "X-Vip", "");
        CedarPolicyEngine engine = new CedarPolicyEngine();
        List<GatewayPolicyEntity> rows = List.of(
                row("allow-all", "@id(\"allow-all\") permit(principal, action, resource);"),
                row("no-us", "@id(\"no-us\") forbid(principal, action, resource) when { context.region == \"us\" };"),
                row("vip-only", "@id(\"vip-only\") forbid(principal, action, resource) when { context.vip == false };"));

        PolicyEvaluationResult missing = engine.evaluateEntities(rows, step(resolve(Map.of(), region, vip)),
                Instant.now());
        assertThat(missing.getDecision()).isEqualTo("DENY");
        assertThat(missing.getDecisionBasis()).isEqualTo("EVAL_ERROR");
        assertThat(missing.getReason()).isEqualTo("Policy 'no-us' couldn't be checked: it reads context.region, which "
                + "this request doesn't have, so the request is denied (fail-closed).");

        PolicyEvaluationResult notYesNo = engine.evaluateEntities(rows,
                step(resolve(Map.of("X-Region", "eu", "X-Vip", "maybe"), region, vip)), Instant.now());
        assertThat(notYesNo.getDecisionBasis()).as("a yes/no that isn't one never reads as false")
                .isEqualTo("EVAL_ERROR");
        assertThat(notYesNo.getReason()).startsWith("Policy 'vip-only' couldn't be checked");

        PolicyEvaluationResult told = engine.evaluateEntities(rows,
                step(resolve(Map.of("X-Region", "eu", "X-Vip", "true"), region, vip)), Instant.now());
        assertThat(told.getDecision()).isEqualTo("ALLOW");
        PolicyEvaluationResult us = engine.evaluateEntities(rows,
                step(resolve(Map.of("X-Region", "us", "X-Vip", "true"), region, vip)), Instant.now());
        assertThat(us.decidedBy()).isEqualTo("no-us");
    }

    @Test
    @DisplayName("a value that can't fit the attribute's type is refused when saved, in the form's own words")
    void valueMustFitType() {
        TenantContext.set(TENANT);
        when(repository.save(any(GatewayCustomAttributeEntity.class))).thenAnswer(inv -> inv.getArgument(0));
        CustomAttributeService service = new CustomAttributeService(repository, mock(AgentRegistryService.class),
                mock(GatewayAuditService.class), policies);
        String number = "A whole number needs a whole number as its value.";
        String yesNo = "A yes or no value is written true or false.";
        assertThat(service.create(header("riskScore", "INTEGER", "X-Risk", "high")).error()).isEqualTo(number);
        assertThat(service.create(header("riskScore", "integer", "X-Risk", "99999999999999999999")).error())
                .isEqualTo(number);
        assertThat(service.create(header("vip", "BOOLEAN", "X-Vip", "yes")).error()).isEqualTo(yesNo);
        GatewayCustomAttributeEntity fixed = header("tier", "BOOLEAN", null, "maybe");
        fixed.setValueSource("STATIC");
        assertThat(service.create(fixed).error()).isEqualTo(yesNo);
        GatewayCustomAttributeEntity field = header("seen", "INTEGER", "totalRequests", "lots");
        field.setValueSource("AGENT_FIELD");
        assertThat(service.create(field).error()).as("an agent field's fallback too").isEqualTo(number);
        verify(repository, never()).save(any());

        assertThat(service.create(header("riskScore", "INTEGER", "X-Risk", "-5")).success()).isTrue();
        assertThat(service.create(header("vip", "BOOLEAN", "X-Vip", "TRUE")).success()).isTrue();
        assertThat(service.create(header("region", "STRING", "X-Region", "")).success()).as("empty is none").isTrue();
        assertThat(service.create(header("note", "STRING", "X-Note", "any text")).success()).isTrue();
    }

    @Test
    @DisplayName("a refused change leaves the stored attribute exactly as it was, and nothing is saved")
    void refusedChangeChangesNothing() {
        TenantContext.set(TENANT);
        GatewayCustomAttributeEntity stored = header("riskScore", "INTEGER", "X-Risk", "0");
        stored.setDisplayName("Risk score");
        when(repository.findByIdAndWsTenantName(stored.getId(), TENANT)).thenReturn(Optional.of(stored));
        when(policies.findAllByWsTenantName(TENANT)).thenReturn(List.of(GatewayPolicyEntity.builder()
                .id(UUID.randomUUID()).wsTenantName(TENANT).policyName("risky").enabled(true)
                .policyText("forbid(principal, action, resource) when { context.riskScore > 50 };").build()));
        CustomAttributeService service = new CustomAttributeService(repository, mock(AgentRegistryService.class),
                mock(GatewayAuditService.class), policies);
        String before = stored.toString();

        GatewayCustomAttributeEntity badSource = GatewayCustomAttributeEntity.builder().displayName("Changed")
                .description("Changed").defaultValue("7").valueSource("NOPE").build();
        assertThat(service.update(stored.getId(), badSource).success()).isFalse();
        GatewayCustomAttributeEntity badValue = GatewayCustomAttributeEntity.builder().displayName("Changed")
                .defaultValue("high").build();
        assertThat(service.update(stored.getId(), badValue).error())
                .isEqualTo("A whole number needs a whole number as its value.");
        GatewayCustomAttributeEntity typeInUse = GatewayCustomAttributeEntity.builder().displayName("Changed")
                .dataType("STRING").build();
        assertThat(service.update(stored.getId(), typeInUse).error()).startsWith("Policy \"risky\" uses this attribute");
        GatewayCustomAttributeEntity noHeader = GatewayCustomAttributeEntity.builder().displayName("Changed")
                .sourceKey(" ").build();
        assertThat(service.update(stored.getId(), noHeader).success()).isFalse();
        assertThat(stored.toString()).as("the stored row as it was").isEqualTo(before);
        verify(repository, never()).save(any());

        when(repository.save(any(GatewayCustomAttributeEntity.class))).thenAnswer(inv -> inv.getArgument(0));
        GatewayCustomAttributeEntity good = GatewayCustomAttributeEntity.builder().displayName("Risk")
                .defaultValue("10").sourceKey("X-Risk-Score").build();
        assertThat(service.update(stored.getId(), good).success()).isTrue();
        assertThat(stored.getDisplayName()).isEqualTo("Risk");
        assertThat(stored.getDefaultValue()).isEqualTo("10");
        assertThat(stored.getSourceKey()).isEqualTo("X-Risk-Score");
        assertThat(stored.getDataType()).isEqualTo("INTEGER");
        assertThat(stored.getValueSource()).isEqualTo("HEADER");
    }

    private static GatewayPolicyEntity row(String name, String text) {
        return GatewayPolicyEntity.builder().policyName(name).policyText(text).enabled(true).priority(100).build();
    }

    private static PolicyEvaluationRequest step(Map<String, Object> values) {
        PolicyEvaluationRequest r = PolicyEvaluationRequest.builder().agentName("advisor").action("toolCall")
                .resourceType("TOOL").resourceName("lookup").customAttributes(new HashMap<>(values)).build();
        r.setActChain(List.of(Map.of("type", "human", "id", "p", "verified", true),
                Map.of("type", "agent", "id", "advisor", "verified", true)));
        return r;
    }
}
