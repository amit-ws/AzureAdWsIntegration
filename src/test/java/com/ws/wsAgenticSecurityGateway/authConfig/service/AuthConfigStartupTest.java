package com.ws.wsAgenticSecurityGateway.authConfig.service;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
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
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.SmartInitializingSingleton;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.context.event.EventListener;
import org.springframework.test.util.ReflectionTestUtils;

import java.lang.reflect.Method;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * The sign-in settings are read before the gateway takes requests (M0b, step 4), so no request is ever served under the
 * "none" default while a sign-in is configured; a settings row that can't be read stops startup. Every change to the
 * settings refreshes the issuer list, an issuer change keeps the old issuer's tenant for its grace window, and an
 * issuer can't be given to a second tenant.
 */
class AuthConfigStartupTest {

    private static final String KC = "http://localhost:8180/realms/ws-gateway";
    private static final String NEW_KC = "https://login.example.com/realms/ws-gateway";

    private final GatewayAuthConfigRepository repository = mock(GatewayAuthConfigRepository.class);
    private final GatewayAuditService audit = mock(GatewayAuditService.class);
    private final AgentRegistryService agents = mock(AgentRegistryService.class);
    private final IssuerTenants issuerTenants = mock(IssuerTenants.class);
    private final List<GatewayAuthConfigEntity> signInRows = new ArrayList<>();
    private AuthConfigService service;
    private ListAppender<ILoggingEvent> logs;

    @BeforeEach
    void setUp() {
        service = new AuthConfigService(repository, mock(SecretCryptoService.class), audit, new ObjectMapper(), agents,
                issuerTenants);
        when(repository.findFirstByEnabledTrueOrderByCreatedAtAsc()).thenReturn(Optional.empty());
        when(repository.findByEnabledTrueAndAuthMode("oauth2")).thenAnswer(inv -> List.copyOf(signInRows));
        when(repository.save(any())).thenAnswer(inv -> inv.getArgument(0));
        logs = new ListAppender<>();
        logs.start();
        ((Logger) LoggerFactory.getLogger(AuthConfigService.class)).addAppender(logs);
    }

    @AfterEach
    void tearDown() {
        ((Logger) LoggerFactory.getLogger(AuthConfigService.class)).detachAppender(logs);
        TenantContext.clear();
    }

    private static GatewayAuthConfigEntity row(String tenant, String issuer) {
        return GatewayAuthConfigEntity.builder().id(UUID.randomUUID()).wsTenantName(tenant).authMode("oauth2")
                .issuerUri(issuer).jwksUri(issuer + "/protocol/openid-connect/certs").enabled(true)
                .gracePeriodMinutes(30).build();
    }

    private static AuthConfigRequest request(String issuer) {
        return AuthConfigRequest.builder().authMode("oauth2").issuerUri(issuer)
                .jwksUri(issuer + "/protocol/openid-connect/certs").enabled(true).gracePeriodMinutes(30).build();
    }

    // ── Startup ──────────────────────────────────────────────────────────────────────────────────────────────────

    @Test
    @DisplayName("the settings are read once every bean exists, before the port opens, not when the app is ready")
    void loadsBeforeThePortOpens() {
        assertThat(SmartInitializingSingleton.class.isAssignableFrom(AuthConfigService.class)).isTrue();
        for (Method m : AuthConfigService.class.getDeclaredMethods()) {
            EventListener listener = m.getAnnotation(EventListener.class);
            if (listener != null) {
                assertThat(Arrays.asList(listener.value())).doesNotContain(ApplicationReadyEvent.class);
                assertThat(Arrays.asList(listener.classes())).doesNotContain(ApplicationReadyEvent.class);
            }
        }
    }

    @Test
    @DisplayName("a sign-in row is in force as soon as startup has run, with the issuer list loaded")
    void rowInForceAtStartup() {
        when(repository.findFirstByEnabledTrueOrderByCreatedAtAsc()).thenReturn(Optional.of(row("amitdev.local", KC)));
        assertThat(service.getEffectiveMode()).isEqualTo("none");

        service.afterSingletonsInstantiated();

        assertThat(service.getEffectiveMode()).isEqualTo("oauth2");
        verify(issuerTenants).loadAtStartup();
    }

    @Test
    @DisplayName("a settings row that can't be read stops startup, in plain words")
    void unreadableRowStopsStartup() {
        when(repository.findFirstByEnabledTrueOrderByCreatedAtAsc()).thenThrow(new IllegalStateException("db down"));
        assertThatThrownBy(() -> service.afterSingletonsInstantiated())
                .isInstanceOf(IllegalStateException.class)
                .hasMessage("The sign-in settings couldn't be read from the database, so the gateway didn't start.");
        assertThat(service.getEffectiveMode()).isEqualTo("none");
    }

    @Test
    @DisplayName("an issuer list that can't be read stops startup too")
    void unreadableIssuerListStopsStartup() {
        org.mockito.Mockito.doThrow(new IllegalStateException("db down")).when(issuerTenants).loadAtStartup();
        assertThatThrownBy(() -> service.afterSingletonsInstantiated())
                .isInstanceOf(IllegalStateException.class)
                .hasMessage(AuthConfigService.STARTUP_READ_FAILED);
    }

    @Test
    @DisplayName("sign-in from the environment with an issuer no tenant names is called out at startup")
    void environmentIssuerNotLinked() {
        ReflectionTestUtils.setField(service, "envAuthMode", "oauth2");
        ReflectionTestUtils.setField(service, "envIssuerUri", KC);
        service.afterSingletonsInstantiated();
        assertThat(service.getEffectiveMode()).isEqualTo("oauth2");
        assertThat(logs.list).anySatisfy(e -> {
            assertThat(e.getLevel()).isEqualTo(Level.WARN);
            assertThat(e.getFormattedMessage()).contains(KC).contains("no tenant's sign-in settings name");
        });
    }

    // ── One issuer, one tenant ───────────────────────────────────────────────────────────────────────────────────

    @Test
    @DisplayName("saving an issuer another tenant uses is refused (409), and nothing is saved")
    void issuerInUseOnCreate() {
        signInRows.add(row("tenant.a", KC));
        TenantContext.set("tenant.b");
        assertThatThrownBy(() -> service.createAuthConfig(request(KC), "admin", "127.0.0.1"))
                .isInstanceOf(IssuerInUseException.class)
                .hasMessage("This sign-in issuer is already used by another tenant.");
        verify(repository, never()).save(any());
        verify(issuerTenants, never()).invalidate();
    }

    @Test
    @DisplayName("a disabled row, or another sign-in mode, doesn't hold an issuer; a saved row refreshes the list")
    void onlyWorkingSignInsHoldAnIssuer() {
        GatewayAuthConfigEntity disabled = row("tenant.a", KC);
        disabled.setEnabled(false);
        signInRows.add(disabled);
        TenantContext.set("tenant.b");
        when(repository.findFirstByEnabledTrueAndWsTenantNameOrderByCreatedAtAsc("tenant.b"))
                .thenReturn(Optional.empty());

        service.createAuthConfig(request(KC), "admin", "127.0.0.1");

        verify(repository).save(any());
        verify(issuerTenants).invalidate();
    }

    @Test
    @DisplayName("changing a tenant's issuer to one another tenant uses is refused, and nothing changes")
    void issuerInUseOnUpdate() {
        GatewayAuthConfigEntity mine = row("tenant.b", NEW_KC);
        signInRows.add(row("tenant.a", KC));
        signInRows.add(mine);
        TenantContext.set("tenant.b");
        when(repository.findFirstByWsTenantNameOrderByCreatedAtAsc("tenant.b")).thenReturn(Optional.of(mine));

        assertThatThrownBy(() -> service.updateAuthConfig(request(KC), "admin", "127.0.0.1"))
                .isInstanceOf(IssuerInUseException.class);
        assertThat(mine.getIssuerUri()).isEqualTo(NEW_KC);
        verify(repository, never()).save(any());
    }

    @Test
    @DisplayName("a tenant changing its issuer: the list is refreshed and the old issuer keeps the tenant for the window")
    void issuerChangeHoldsTheOldIssuer() {
        GatewayAuthConfigEntity mine = row("amitdev.local", KC);
        signInRows.add(mine);
        TenantContext.set("amitdev.local");
        when(repository.findFirstByWsTenantNameOrderByCreatedAtAsc("amitdev.local")).thenReturn(Optional.of(mine));
        com.ws.wsAgenticSecurityGateway.authConfig.service.DelegatingJwtDecoder decoder =
                mock(com.ws.wsAgenticSecurityGateway.authConfig.service.DelegatingJwtDecoder.class);
        service.setDelegatingJwtDecoder(decoder);

        Instant before = Instant.now();
        service.updateAuthConfig(request(NEW_KC), "admin", "127.0.0.1");

        verify(issuerTenants).invalidate();
        verify(decoder).swapDecoder(any(), anyInt(), eq(KC));
        ArgumentCaptor<Instant> until = ArgumentCaptor.forClass(Instant.class);
        verify(issuerTenants).holdRetiredIssuer(eq(KC), eq("amitdev.local"), until.capture());
        assertThat(until.getValue()).isBetween(before.plus(Duration.ofMinutes(30)),
                Instant.now().plus(Duration.ofMinutes(30)));
    }

    @Test
    @DisplayName("removing a tenant's sign-in refreshes the list")
    void deleteRefreshes() {
        GatewayAuthConfigEntity mine = row("amitdev.local", KC);
        TenantContext.set("amitdev.local");
        when(repository.findFirstByWsTenantNameOrderByCreatedAtAsc("amitdev.local")).thenReturn(Optional.of(mine));
        service.deleteAuthConfig("admin", "127.0.0.1");
        verify(repository).delete(mine);
        verify(issuerTenants).invalidate();
    }
}
