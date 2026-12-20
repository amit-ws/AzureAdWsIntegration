package com.ws.wsAgenticSecurityGateway.authConfig.service;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.ws.wsAgenticSecurityGateway.agentRegistry.service.AgentRegistryService;
import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.authConfig.dto.AuthConfigRequest;
import com.ws.wsAgenticSecurityGateway.authConfig.dto.AuthConfigResponse;
import com.ws.wsAgenticSecurityGateway.authConfig.entity.GatewayAuthConfigEntity;
import com.ws.wsAgenticSecurityGateway.authConfig.repository.GatewayAuthConfigRepository;
import com.ws.wsAgenticSecurityGateway.common.context.TenantContext;
import com.ws.wsAgenticSecurityGateway.common.crypto.KeyUnavailableException;
import com.ws.wsAgenticSecurityGateway.common.crypto.SecretCryptoService;
import com.ws.wsAgenticSecurityGateway.common.crypto.TestCrypto;
import com.ws.wsAgenticSecurityGateway.security.IssuerTenants;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * The client secret in a tenant's sign-in settings is kept encrypted under that tenant's own key (build order step
 * 55), when the settings are made and when the secret is changed, and is never shown back.
 */
class AuthConfigSecretTest {

    private static final String KC = "http://localhost:8180/realms/ws-gateway";
    private static final String TENANT = "amitdev.local";
    private static final String MASKED = "***REDACTED***";

    private final GatewayAuthConfigRepository repository = mock(GatewayAuthConfigRepository.class);
    private final SecretCryptoService crypto = TestCrypto.crypto();
    private AuthConfigService service;

    @BeforeEach
    void setUp() {
        service = new AuthConfigService(repository, crypto, mock(GatewayAuditService.class), new ObjectMapper(),
                mock(AgentRegistryService.class), mock(IssuerTenants.class));
        when(repository.findFirstByEnabledTrueOrderByCreatedAtAsc()).thenReturn(Optional.empty());
        when(repository.findFirstByEnabledTrueAndWsTenantNameOrderByCreatedAtAsc(any())).thenReturn(Optional.empty());
        when(repository.save(any())).thenAnswer(inv -> inv.getArgument(0));
        service.setDelegatingJwtDecoder(mock(DelegatingJwtDecoder.class));
        TenantContext.set(TENANT);
    }

    @AfterEach
    void tearDown() {
        TenantContext.clear();
    }

    private static AuthConfigRequest request(String secret) {
        return AuthConfigRequest.builder().authMode("oauth2").issuerUri(KC).jwksUri(KC + "/protocol/openid-connect/certs")
                .enabled(true).gracePeriodMinutes(30).introspectionClientId("gateway-introspection")
                .introspectionClientSecret(secret).build();
    }

    @Test
    @DisplayName("made: the secret is kept encrypted under the tenant's own key and shown back masked")
    void sealedWhenMade() {
        String secret = "a-made-up-secret-for-this-test";
        AuthConfigResponse shown = service.createAuthConfig(request(secret), "admin", "127.0.0.1");

        ArgumentCaptor<GatewayAuthConfigEntity> saved = ArgumentCaptor.forClass(GatewayAuthConfigEntity.class);
        verify(repository).save(saved.capture());
        String stored = saved.getValue().getIntrospectionClientSecret();
        assertThat(stored).startsWith("ENCv2:" + crypto.activeKeyId(TENANT) + ":").doesNotContain(secret);
        assertThat(crypto.decryptIfEncrypted(TENANT, stored)).isEqualTo(secret);
        assertThatThrownBy(() -> crypto.decryptIfEncrypted("other.tenant", stored))
                .isInstanceOf(KeyUnavailableException.class);
        assertThat(shown.getIntrospectionClientSecret()).isEqualTo(MASKED);
    }

    @Test
    @DisplayName("changed: the new secret is kept under the tenant's own key; the masked value sent back keeps it")
    void sealedWhenChanged() {
        GatewayAuthConfigEntity mine = GatewayAuthConfigEntity.builder().wsTenantName(TENANT).authMode("oauth2")
                .issuerUri(KC).jwksUri(KC + "/protocol/openid-connect/certs").enabled(true).build();
        when(repository.findFirstByWsTenantNameOrderByCreatedAtAsc(TENANT)).thenReturn(Optional.of(mine));

        String secret = "a-changed-secret-for-this-test";
        service.updateAuthConfig(request(secret), "admin", "127.0.0.1");
        String stored = mine.getIntrospectionClientSecret();
        assertThat(stored).startsWith("ENCv2:" + crypto.activeKeyId(TENANT) + ":").doesNotContain(secret);
        assertThat(crypto.decryptIfEncrypted(TENANT, stored)).isEqualTo(secret);
        assertThatThrownBy(() -> crypto.decryptIfEncrypted("other.tenant", stored))
                .isInstanceOf(KeyUnavailableException.class);

        assertThat(service.updateAuthConfig(request(MASKED), "admin", "127.0.0.1").getIntrospectionClientSecret())
                .isEqualTo(MASKED);
        assertThat(mine.getIntrospectionClientSecret()).as("the masked value changes nothing").isEqualTo(stored);
    }
}
