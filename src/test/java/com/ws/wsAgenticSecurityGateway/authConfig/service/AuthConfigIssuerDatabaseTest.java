package com.ws.wsAgenticSecurityGateway.authConfig.service;

import com.ws.ThrowawayDatabaseTest;
import com.ws.wsAgenticSecurityGateway.authConfig.dto.AuthConfigRequest;
import com.ws.wsAgenticSecurityGateway.authConfig.entity.GatewayAuthConfigEntity;
import com.ws.wsAgenticSecurityGateway.authConfig.repository.GatewayAuthConfigRepository;
import com.ws.wsAgenticSecurityGateway.common.context.TenantContext;
import com.ws.wsAgenticSecurityGateway.security.IssuerTenants;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;

import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * On a real PostgreSQL started from an empty database (M0b, step 4): the gateway starts with the sign-in settings read
 * and the issuer list loaded, the list's query works, and an issuer can't be given to a second tenant.
 */
@ThrowawayDatabaseTest
class AuthConfigIssuerDatabaseTest {

    private static final String ISSUER = "https://login.example.com/realms/db-test";

    @Autowired
    private AuthConfigService authConfig;
    @Autowired
    private IssuerTenants issuerTenants;
    @Autowired
    private GatewayAuthConfigRepository repository;

    private final List<UUID> created = new ArrayList<>();

    @AfterEach
    void cleanUp() {
        created.forEach(repository::deleteById);
        issuerTenants.invalidate();
        TenantContext.clear();
    }

    @Test
    @DisplayName("fresh database: the issuer list is loaded at startup, follows a saved row, and one issuer stays with "
            + "one tenant")
    void oneIssuerOneTenant() {
        assertThat(issuerTenants.available()).as("loaded before the gateway took requests").isTrue();
        assertThat(issuerTenants.tenantOf(ISSUER)).isNull();

        GatewayAuthConfigEntity a = repository.save(GatewayAuthConfigEntity.builder().wsTenantName("tenant.a")
                .authMode("oauth2").issuerUri(ISSUER).jwksUri(ISSUER + "/certs").enabled(true).build());
        created.add(a.getId());
        issuerTenants.invalidate();
        assertThat(issuerTenants.tenantOf(ISSUER)).isEqualTo("tenant.a");
        assertThat(repository.findByEnabledTrueAndAuthMode("oauth2")).extracting(GatewayAuthConfigEntity::getId)
                .contains(a.getId());

        TenantContext.set("tenant.b");
        assertThatThrownBy(() -> authConfig.createAuthConfig(AuthConfigRequest.builder().authMode("oauth2")
                .issuerUri(ISSUER).jwksUri(ISSUER + "/certs").enabled(true).gracePeriodMinutes(30).build(),
                "admin", "127.0.0.1"))
                .isInstanceOf(IssuerInUseException.class)
                .hasMessage("This sign-in issuer is already used by another tenant.");
        assertThat(repository.findFirstByWsTenantNameOrderByCreatedAtAsc("tenant.b")).isEmpty();
        assertThat(issuerTenants.tenantOf(ISSUER)).isEqualTo("tenant.a");
    }
}
