package com.ws.wsAgenticSecurityGateway.authConfig.service;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.ws.wsAgenticSecurityGateway.agentRegistry.service.AgentRegistryService;
import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.authConfig.dto.AuthConfigRequest;
import com.ws.wsAgenticSecurityGateway.authConfig.entity.GatewayAuthConfigEntity;
import com.ws.wsAgenticSecurityGateway.authConfig.repository.GatewayAuthConfigRepository;
import com.ws.wsAgenticSecurityGateway.common.context.TenantContext;
import com.ws.wsAgenticSecurityGateway.common.crypto.SecretCryptoService;
import com.ws.wsAgenticSecurityGateway.security.IssuerTenants;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * The start of the user names a tenant's sign-in provider gives machine accounts lives in its sign-in settings (build
 * order step 53): the gateway's default until an admin names another or none, kept across changes that leave it out,
 * read per tenant, and checked before it is saved.
 */
class MachineAccountPrefixTest {

    private static final String KC = "http://localhost:8180/realms/ws-gateway";
    private static final String TENANT = "amitdev.local";

    private final GatewayAuthConfigRepository repository = mock(GatewayAuthConfigRepository.class);
    private AuthConfigService service;

    @BeforeEach
    void setUp() {
        service = new AuthConfigService(repository, mock(SecretCryptoService.class), mock(GatewayAuditService.class),
                new ObjectMapper(), mock(AgentRegistryService.class), mock(IssuerTenants.class));
        when(repository.findFirstByEnabledTrueOrderByCreatedAtAsc()).thenReturn(Optional.empty());
        when(repository.save(any())).thenAnswer(inv -> inv.getArgument(0));
        service.setDelegatingJwtDecoder(mock(DelegatingJwtDecoder.class));
    }

    @AfterEach
    void tearDown() {
        TenantContext.clear();
    }

    private static GatewayAuthConfigEntity row(String prefix) {
        return GatewayAuthConfigEntity.builder().wsTenantName(TENANT).authMode("oauth2").issuerUri(KC)
                .jwksUri(KC + "/protocol/openid-connect/certs").enabled(true).machineAccountPrefix(prefix).build();
    }

    private static AuthConfigRequest request(String prefix) {
        return AuthConfigRequest.builder().authMode("oauth2").issuerUri(KC).jwksUri(KC + "/protocol/openid-connect/certs")
                .enabled(true).gracePeriodMinutes(30).machineAccountPrefix(prefix).build();
    }

    @Test
    @DisplayName("the default until a setting names another, an empty setting names none, an unknown tenant reads the "
            + "default")
    void perTenant() {
        when(repository.findFirstByWsTenantNameOrderByCreatedAtAsc(TENANT)).thenReturn(Optional.of(row(null)));
        assertThat(service.machineAccountPrefix(TENANT)).isEqualTo("service-account-");

        AuthConfigService other = new AuthConfigService(repository, mock(SecretCryptoService.class),
                mock(GatewayAuditService.class), new ObjectMapper(), mock(AgentRegistryService.class),
                mock(IssuerTenants.class));
        when(repository.findFirstByWsTenantNameOrderByCreatedAtAsc("okta.tenant")).thenReturn(Optional.of(row("svc-")));
        when(repository.findFirstByWsTenantNameOrderByCreatedAtAsc("none.tenant")).thenReturn(Optional.of(row("")));
        assertThat(other.machineAccountPrefix("okta.tenant")).isEqualTo("svc-");
        assertThat(other.machineAccountPrefix("none.tenant")).isEmpty();
        assertThat(other.machineAccountPrefix("unknown.tenant")).isEqualTo("service-account-");
        assertThat(other.machineAccountPrefix(null)).isEqualTo("service-account-");
        when(repository.findFirstByWsTenantNameOrderByCreatedAtAsc("broken.tenant"))
                .thenThrow(new IllegalStateException("connection refused"));
        assertThat(other.machineAccountPrefix("broken.tenant")).as("unreadable: the default")
                .isEqualTo("service-account-");
    }

    @Test
    @DisplayName("kept for a while, and read again as soon as the settings change")
    void keptUntilChanged() {
        GatewayAuthConfigEntity mine = row("svc-");
        when(repository.findFirstByWsTenantNameOrderByCreatedAtAsc(TENANT)).thenReturn(Optional.of(mine));
        assertThat(service.machineAccountPrefix(TENANT)).isEqualTo("svc-");
        assertThat(service.machineAccountPrefix(TENANT)).isEqualTo("svc-");
        verify(repository, times(1)).findFirstByWsTenantNameOrderByCreatedAtAsc(TENANT);

        TenantContext.set(TENANT);
        service.updateAuthConfig(request("robot-"), "admin", "127.0.0.1");
        assertThat(mine.getMachineAccountPrefix()).isEqualTo("robot-");
        assertThat(service.machineAccountPrefix(TENANT)).isEqualTo("robot-");
    }

    @Test
    @DisplayName("a change that leaves the prefix out keeps the one in force; an empty one names none; the answer "
            + "shows the prefix in force")
    void changes() {
        GatewayAuthConfigEntity mine = row("svc-");
        when(repository.findFirstByWsTenantNameOrderByCreatedAtAsc(TENANT)).thenReturn(Optional.of(mine));
        TenantContext.set(TENANT);

        assertThat(service.updateAuthConfig(request(null), "admin", "127.0.0.1").getMachineAccountPrefix())
                .isEqualTo("svc-");
        assertThat(mine.getMachineAccountPrefix()).isEqualTo("svc-");
        assertThat(service.updateAuthConfig(request(""), "admin", "127.0.0.1").getMachineAccountPrefix()).isEmpty();
        assertThat(mine.getMachineAccountPrefix()).isEmpty();

        GatewayAuthConfigEntity fresh = row(null);
        when(repository.findFirstByWsTenantNameOrderByCreatedAtAsc(TENANT)).thenReturn(Optional.of(fresh));
        assertThat(service.updateAuthConfig(request(null), "admin", "127.0.0.1").getMachineAccountPrefix())
                .as("never set: the default is shown").isEqualTo("service-account-");
    }

    @Test
    @DisplayName("the settings read always shows the prefix in force, also before any are stored")
    void shownWhenRead() {
        TenantContext.set(TENANT);
        when(repository.findFirstByEnabledTrueAndWsTenantNameOrderByCreatedAtAsc(TENANT)).thenReturn(Optional.empty());
        assertThat(service.getEffectiveConfig().getMachineAccountPrefix()).isEqualTo("service-account-");
        when(repository.findFirstByEnabledTrueAndWsTenantNameOrderByCreatedAtAsc(TENANT))
                .thenReturn(Optional.of(row("svc-")));
        assertThat(service.getEffectiveConfig().getMachineAccountPrefix()).isEqualTo("svc-");
        when(repository.findFirstByEnabledTrueAndWsTenantNameOrderByCreatedAtAsc(TENANT))
                .thenReturn(Optional.of(row("")));
        assertThat(service.getEffectiveConfig().getMachineAccountPrefix()).isEmpty();
    }

    @Test
    @DisplayName("a new setting takes the prefix it is given, or the default")
    void created() {
        when(repository.findFirstByWsTenantNameOrderByCreatedAtAsc(any())).thenReturn(Optional.empty());
        TenantContext.set("new.tenant");
        ArgumentCaptor<GatewayAuthConfigEntity> saved = ArgumentCaptor.forClass(GatewayAuthConfigEntity.class);
        assertThat(service.createAuthConfig(request("svc-"), "admin", "127.0.0.1").getMachineAccountPrefix())
                .isEqualTo("svc-");
        assertThat(service.createAuthConfig(request(null), "admin", "127.0.0.1").getMachineAccountPrefix())
                .isEqualTo("service-account-");
        verify(repository, times(2)).save(saved.capture());
        assertThat(saved.getAllValues()).extracting(GatewayAuthConfigEntity::getMachineAccountPrefix)
                .containsExactly("svc-", null);
    }

    @Test
    @DisplayName("only the start of a plain user name, up to 64 characters, may be saved: anything else is refused "
            + "before anything is read or saved")
    void checkedBeforeSaving() {
        GatewayAuthConfigEntity mine = row("svc-");
        when(repository.findFirstByWsTenantNameOrderByCreatedAtAsc(TENANT)).thenReturn(Optional.of(mine));
        TenantContext.set(TENANT);
        for (String ok : new String[]{"", "service-account-", "svc.", "robot_", "a@b-", "a".repeat(64)}) {
            assertThat(service.updateAuthConfig(request(ok), "admin", "127.0.0.1").getMachineAccountPrefix())
                    .isEqualTo(ok);
        }
        org.mockito.Mockito.clearInvocations(repository);
        for (String bad : new String[]{"svc ", "svc*", "<b>", "a".repeat(65), "svc-\n", "sv\u00e9-", "%"}) {
            org.assertj.core.api.Assertions.assertThatThrownBy(() -> service.updateAuthConfig(request(bad), "admin",
                    "127.0.0.1")).as(bad).isInstanceOf(MachineAccountPrefixException.class)
                    .hasMessage("The machine account prefix may use letters, digits, '.', '_', '@' and '-', up to 64 "
                            + "of them.");
            org.assertj.core.api.Assertions.assertThatThrownBy(() -> service.createAuthConfig(request(bad), "admin",
                    "127.0.0.1")).as(bad).isInstanceOf(MachineAccountPrefixException.class);
        }
        verify(repository, org.mockito.Mockito.never()).save(any());
        verify(repository, org.mockito.Mockito.never()).findFirstByWsTenantNameOrderByCreatedAtAsc(any());
        assertThat(mine.getMachineAccountPrefix()).isEqualTo("a".repeat(64));
    }

    @Test
    @DisplayName("the settings route answers a refused prefix with 400 and the plain reason")
    void routeRefuses() {
        AuthConfigService refusing = mock(AuthConfigService.class);
        when(refusing.updateAuthConfig(any(), any(), any())).thenThrow(new MachineAccountPrefixException());
        when(refusing.createAuthConfig(any(), any(), any())).thenThrow(new MachineAccountPrefixException());
        com.ws.wsAgenticSecurityGateway.security.ClientAddress address =
                mock(com.ws.wsAgenticSecurityGateway.security.ClientAddress.class);
        when(address.of(any())).thenReturn("127.0.0.1");
        var controller = new com.ws.wsAgenticSecurityGateway.authConfig.controller.AuthConfigController(refusing,
                address);
        var http = new org.springframework.mock.web.MockHttpServletRequest();
        for (var r : java.util.List.of(controller.updateAuthConfig(request("svc "), http),
                controller.createAuthConfig(request("svc "), http))) {
            assertThat(r.getStatusCode().value()).isEqualTo(400);
            assertThat(r.getBody()).isEqualTo(java.util.Map.of("status", "error", "message",
                    MachineAccountPrefixException.MESSAGE));
        }
    }
}
