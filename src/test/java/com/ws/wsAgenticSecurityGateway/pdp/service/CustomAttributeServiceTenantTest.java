package com.ws.wsAgenticSecurityGateway.pdp.service;

import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import com.ws.wsAgenticSecurityGateway.agentRegistry.service.AgentRegistryService;
import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.common.context.TenantContext;
import com.ws.wsAgenticSecurityGateway.pdp.entity.GatewayCustomAttributeEntity;
import com.ws.wsAgenticSecurityGateway.pdp.entity.GatewayPolicyEntity;
import com.ws.wsAgenticSecurityGateway.pdp.repository.GatewayCustomAttributeRepository;
import com.ws.wsAgenticSecurityGateway.pdp.repository.GatewayPolicyRepository;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.slf4j.LoggerFactory;

import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Custom attributes belong to one tenant and can't stand in for the gateway's own values (engine plan M1, item 7): a
 * step gets only its tenant's values; a row with a reserved name is skipped and named once; another tenant's id is
 * not found; and an attribute a policy still uses can't be deleted, or switched off while that policy is on.
 */
class CustomAttributeServiceTenantTest {

    private static final String A = "tenant-a";
    private static final String B = "tenant-b";

    private final GatewayCustomAttributeRepository repository = mock(GatewayCustomAttributeRepository.class);
    private final GatewayPolicyRepository policies = mock(GatewayPolicyRepository.class);
    private final GatewayAuditService audit = mock(GatewayAuditService.class);
    private final CustomAttributeService service =
            new CustomAttributeService(repository, mock(AgentRegistryService.class), audit, policies);
    private ListAppender<ILoggingEvent> logs;

    @BeforeEach
    void setUp() {
        // The gateway's own request values, as Spring gives them: a custom value may not take one of their names.
        service.setPolicyValueNames(List.of(new com.ws.wsAgenticSecurityGateway.intent.service.IntentValueNames()));
        logs = new ListAppender<>();
        logs.start();
        ((Logger) LoggerFactory.getLogger(CustomAttributeService.class)).addAppender(logs);
        when(repository.save(any(GatewayCustomAttributeEntity.class))).thenAnswer(inv -> inv.getArgument(0));
    }

    @AfterEach
    void tearDown() {
        ((Logger) LoggerFactory.getLogger(CustomAttributeService.class)).detachAppender(logs);
        TenantContext.clear();
    }

    private static GatewayCustomAttributeEntity attr(String tenant, String name, String value, boolean enabled) {
        return GatewayCustomAttributeEntity.builder().id(UUID.randomUUID()).wsTenantName(tenant).attributeName(name)
                .dataType("STRING").valueSource("STATIC").defaultValue(value).enabled(enabled).build();
    }

    private static GatewayPolicyEntity policy(String name, String text, boolean enabled) {
        return GatewayPolicyEntity.builder().id(UUID.randomUUID()).wsTenantName(A).policyName(name).policyText(text)
                .enabled(enabled).build();
    }

    private void owns(String tenant, GatewayCustomAttributeEntity... rows) {
        when(repository.findAllByWsTenantName(tenant)).thenReturn(List.of(rows));
        when(repository.findByEnabledTrueAndWsTenantNameOrderByAttributeNameAsc(tenant)).thenReturn(
                List.of(rows).stream().filter(r -> Boolean.TRUE.equals(r.getEnabled())).toList());
        for (GatewayCustomAttributeEntity r : rows) {
            when(repository.findByIdAndWsTenantName(r.getId(), tenant)).thenReturn(Optional.of(r));
        }
    }

    private void policiesOfA(GatewayPolicyEntity... rows) {
        when(policies.findAllByWsTenantName(A)).thenReturn(List.of(rows));
        when(policies.findByEnabledTrueAndWsTenantNameOrderByPriorityAsc(A)).thenReturn(
                List.of(rows).stream().filter(p -> Boolean.TRUE.equals(p.getEnabled())).toList());
    }

    @Test
    @DisplayName("a step gets only its own tenant's values, and none without a tenant")
    void tenantValues() {
        owns(A, attr(A, "region", "eu", true));
        owns(B, attr(B, "region", "us", true), attr(B, "tier", "gold", false));

        assertThat(service.resolveAttributes(A, Map.of(), Map.of(), "x")).containsExactly(Map.entry("region", "eu"));
        assertThat(service.resolveAttributes(B, Map.of(), Map.of(), "x")).containsExactly(Map.entry("region", "us"));
        assertThat(service.resolveAttributes(null, Map.of(), Map.of(), "x")).isEmpty();
        assertThat(service.resolveAttributes(A, Map.of(), Map.of(), "x")).containsEntry("region", "eu");
        verify(repository, times(1)).findByEnabledTrueAndWsTenantNameOrderByAttributeNameAsc(A); // cached per tenant
        verify(repository, never()).findByEnabledTrueOrderByAttributeNameAsc();
    }

    @Test
    @DisplayName("a stored row with a reserved name is skipped, and named once")
    void reservedRowSkipped() {
        owns(A, attr(A, "rootVerified", "true", true), attr(A, "intentOn", "true", true), attr(A, "region", "eu", true));
        assertThat(service.resolveAttributes(A, Map.of(), Map.of(), "x")).containsOnlyKeys("region");
        assertThat(service.resolveAttributes(A, Map.of(), Map.of(), "x")).containsOnlyKeys("region");
        assertThat(logs.list).extracting(ILoggingEvent::getFormattedMessage).containsExactlyInAnyOrder(
                "Custom attribute 'rootVerified' (tenant 'tenant-a') uses a name the gateway keeps for its own value, "
                        + "so it is ignored.",
                "Custom attribute 'intentOn' (tenant 'tenant-a') uses a name the gateway keeps for its own value, so "
                        + "it is ignored.");
        TenantContext.set(A);
        assertThat(service.getEnabledAttributes()).extracting(GatewayCustomAttributeEntity::getAttributeName)
                .containsExactly("region");
    }

    @Test
    @DisplayName("another tenant's id is not found: get, update, delete and switch")
    void otherTenantsId() {
        GatewayCustomAttributeEntity theirs = attr(B, "region", "us", true);
        owns(B, theirs);
        TenantContext.set(A);
        when(repository.findByIdAndWsTenantName(theirs.getId(), A)).thenReturn(Optional.empty());

        assertThat(service.getById(theirs.getId())).isEmpty();
        assertThat(service.update(theirs.getId(), GatewayCustomAttributeEntity.builder().defaultValue("x").build())
                .error()).isEqualTo("Attribute not found: " + theirs.getId());
        assertThat(service.delete(theirs.getId()).outcome()).isEqualTo(CustomAttributeService.Outcome.NOT_FOUND);
        assertThat(service.toggleEnabled(theirs.getId()).outcome()).isEqualTo(CustomAttributeService.Outcome.NOT_FOUND);
        verify(repository, never()).deleteById(any());
        verify(repository, never()).save(any(GatewayCustomAttributeEntity.class));
    }

    @Test
    @DisplayName("delete is refused while any stored policy of the tenant names the attribute (C2)")
    void deleteInUse() {
        GatewayCustomAttributeEntity region = attr(A, "region", "eu", true);
        owns(A, region);
        TenantContext.set(A);
        policiesOfA(policy("eu-only", "permit(principal, action, resource) when { context.region == \"eu\" };", false));
        CustomAttributeService.Change one = service.delete(region.getId());
        assertThat(one.outcome()).isEqualTo(CustomAttributeService.Outcome.IN_USE);
        assertThat(one.error()).isEqualTo("Policy \"eu-only\" uses this attribute. Change or delete that policy first.");

        policiesOfA(policy("eu-only", "permit(principal, action, resource) when { context.region == \"eu\" };", true),
                policy("b-rule", "forbid(principal, action, resource) when { context.region != \"eu\" };", false),
                policy("c-rule", "forbid(principal, action, resource) when { context.regionCode == \"x\" };", true));
        assertThat(service.delete(region.getId()).error())
                .isEqualTo("Policy \"b-rule\" and 1 more use this attribute. Change or delete them first.");
        verify(repository, never()).deleteById(any());

        policiesOfA(policy("c-rule", "forbid(principal, action, resource) when { context.regionCode == \"x\" };", true));
        assertThat(service.delete(region.getId()).outcome()).isEqualTo(CustomAttributeService.Outcome.DONE);
        verify(repository).deleteById(region.getId());
    }

    @Test
    @DisplayName("build order step 21: the type stays while any stored policy names the attribute (C4); other changes go")
    void typeInUse() {
        GatewayCustomAttributeEntity region = attr(A, "region", "eu", true);
        owns(A, region);
        TenantContext.set(A);
        when(repository.save(any(GatewayCustomAttributeEntity.class))).thenAnswer(i -> i.getArgument(0));
        policiesOfA(policy("eu-only", "permit(principal, action, resource) when { context.region == \"eu\" };", false));
        CustomAttributeService.AttributeResult refused = service.update(region.getId(),
                GatewayCustomAttributeEntity.builder().dataType("integer").build());
        assertThat(refused.error()).isEqualTo(
                "Policy \"eu-only\" uses this attribute, so its type can't change. Change or delete that policy first.");
        assertThat(region.getDataType()).isEqualTo("STRING");
        verify(repository, never()).save(any());

        policiesOfA(policy("eu-only", "permit(principal, action, resource) when { context.region == \"eu\" };", true),
                policy("b-rule", "forbid(principal, action, resource) when { context.region != \"eu\" };", false));
        assertThat(service.update(region.getId(), GatewayCustomAttributeEntity.builder().dataType("BOOLEAN").build())
                .error()).isEqualTo("Policy \"b-rule\" and 1 more use this attribute, so its type can't change. "
                + "Change or delete them first.");

        // the same type, and every other change, still go while it's in use
        CustomAttributeService.AttributeResult same = service.update(region.getId(), GatewayCustomAttributeEntity.builder()
                .dataType("string").displayName("Region").defaultValue("us").build());
        assertThat(same.error()).isNull();
        assertThat(region.getDisplayName()).isEqualTo("Region");
        assertThat(region.getDefaultValue()).isEqualTo("us");

        // no policy names it: the type changes
        policiesOfA(policy("c-rule", "forbid(principal, action, resource) when { context.regionCode == \"x\" };", true));
        assertThat(service.update(region.getId(), GatewayCustomAttributeEntity.builder().dataType("INTEGER")
                .defaultValue("7").build()).error()).isNull();
        assertThat(region.getDataType()).isEqualTo("INTEGER");
    }

    @Test
    @DisplayName("switching off is refused while a switched-on policy names it (C3); switching on always works")
    void switchOffInUse() {
        GatewayCustomAttributeEntity region = attr(A, "region", "eu", true);
        owns(A, region);
        TenantContext.set(A);
        policiesOfA(policy("eu-only", "permit(principal, action, resource) when { context.region == \"eu\" };", true),
                policy("eu-off", "permit(principal, action, resource) when { context.region == \"us\" };", false));
        CustomAttributeService.Change refused = service.toggleEnabled(region.getId());
        assertThat(refused.outcome()).isEqualTo(CustomAttributeService.Outcome.IN_USE);
        assertThat(refused.error()).isEqualTo("Policy \"eu-only\" uses this attribute and is switched on. Change it or "
                + "switch it off first.");
        assertThat(region.getEnabled()).isTrue();

        policiesOfA(policy("a-rule", "permit(principal, action, resource) when { context.region == \"eu\" };", true),
                policy("b-rule", "permit(principal, action, resource) when { context.region == \"us\" };", true));
        assertThat(service.toggleEnabled(region.getId()).error()).isEqualTo("Policy \"a-rule\" and 1 more use this "
                + "attribute and are switched on. Change them or switch them off first.");

        policiesOfA(policy("eu-off", "permit(principal, action, resource) when { context.region == \"us\" };", false));
        assertThat(service.toggleEnabled(region.getId()).outcome()).isEqualTo(CustomAttributeService.Outcome.DONE);
        assertThat(region.getEnabled()).isFalse();

        policiesOfA(policy("eu-only", "permit(principal, action, resource) when { context.region == \"eu\" };", true));
        assertThat(service.toggleEnabled(region.getId()).outcome()).isEqualTo(CustomAttributeService.Outcome.DONE);
        assertThat(region.getEnabled()).isTrue();
    }

    @Test
    @DisplayName("create never takes an id from the body, and refuses the gateway's own names (C1)")
    void create() {
        TenantContext.set(A);
        when(repository.existsByAttributeNameAndWsTenantName(anyString(), eq(A))).thenReturn(false);
        GatewayCustomAttributeEntity sent = attr(B, "region", "eu", true);
        UUID theirs = sent.getId();
        assertThat(service.create(sent).success()).isTrue();
        assertThat(sent.getId()).isNull();
        assertThat(sent.getWsTenantName()).isEqualTo(A);
        assertThat(theirs).isNotNull();

        assertThat(service.create(attr(A, "BusinessHours", "true", true)).error())
                .isEqualTo(CustomAttributeService.RESERVED);
    }

    @Test
    @DisplayName("the tenant's names for the save check: on ones may be read, off ones are named; reserved ones neither")
    void namesForTenant() {
        owns(A, attr(A, "region", "eu", true), attr(A, "tier", "gold", false), attr(A, "hour", "3", true));
        PolicyReadCheck.Names names = service.namesForTenant(A);
        assertThat(names.context()).isEqualTo(Set.of("region"));
        assertThat(names.switchedOff()).isEqualTo(Set.of("tier"));
        assertThat(service.namesForTenant(null)).isEqualTo(PolicyReadCheck.Names.BUILT_IN);
    }
}
