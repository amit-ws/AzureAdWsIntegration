package com.ws.wsAgenticSecurityGateway.security;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import com.ws.wsAgenticSecurityGateway.authConfig.entity.GatewayAuthConfigEntity;
import com.ws.wsAgenticSecurityGateway.authConfig.repository.GatewayAuthConfigRepository;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.slf4j.LoggerFactory;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * Which tenant each sign-in issuer belongs to (M0b, step 4): read from the tenants' enabled oauth2 sign-in settings,
 * counted only when exactly one tenant names an issuer, refreshed every few seconds or right after a change, and kept
 * through a failed read. A retired issuer keeps its tenant for the grace window of an issuer change.
 */
class IssuerTenantsTest {

    private static final String KC = "http://localhost:8180/realms/ws-gateway";
    private static final String OTHER = "https://login.example.com/tenant-b";

    private final GatewayAuthConfigRepository repository = mock(GatewayAuthConfigRepository.class);
    private final MutableClock clock = new MutableClock(Instant.parse("2026-12-12T10:00:00Z"));
    private final List<GatewayAuthConfigEntity> rows = new ArrayList<>();
    private final AtomicInteger reads = new AtomicInteger();
    private IssuerTenants tenants;
    private ListAppender<ILoggingEvent> logs;

    @BeforeEach
    void setUp() {
        when(repository.findByEnabledTrueAndAuthMode("oauth2")).thenAnswer(inv -> {
            reads.incrementAndGet();
            return List.copyOf(rows);
        });
        tenants = new IssuerTenants(repository, clock);
        logs = new ListAppender<>();
        logs.start();
        ((Logger) LoggerFactory.getLogger(IssuerTenants.class)).addAppender(logs);
    }

    @AfterEach
    void tearDown() {
        ((Logger) LoggerFactory.getLogger(IssuerTenants.class)).detachAppender(logs);
    }

    private static GatewayAuthConfigEntity row(String tenant, String issuer, boolean enabled, String mode) {
        return GatewayAuthConfigEntity.builder().id(UUID.randomUUID()).wsTenantName(tenant).issuerUri(issuer)
                .enabled(enabled).authMode(mode).build();
    }

    @Test
    @DisplayName("an issuer one tenant names gives that tenant; an unknown, blank or missing issuer gives none")
    void oneTenantPerIssuer() {
        rows.add(row("amitdev.local", KC, true, "oauth2"));
        tenants.loadAtStartup();

        assertThat(tenants.lookup(KC)).isEqualTo(new IssuerTenants.Lookup("amitdev.local", IssuerTenants.Outcome.ONE));
        assertThat(tenants.tenantOf(KC)).isEqualTo("amitdev.local");
        assertThat(tenants.lookup(OTHER).outcome()).isEqualTo(IssuerTenants.Outcome.NONE);
        assertThat(tenants.lookup(" ").outcome()).isEqualTo(IssuerTenants.Outcome.NONE);
        assertThat(tenants.lookup(null).outcome()).isEqualTo(IssuerTenants.Outcome.NONE);
        assertThat(tenants.tenantOf(OTHER)).isNull();
        assertThat(tenants.linkedTenants()).containsExactly("amitdev.local");
    }

    @Test
    @DisplayName("only enabled oauth2 rows with an issuer and a tenant count")
    void onlyWorkingSignInsCount() {
        rows.add(row("off.tenant", OTHER, false, "oauth2"));
        rows.add(row("none.tenant", "https://none.example", true, "none"));
        rows.add(row("blank.issuer", " ", true, "oauth2"));
        rows.add(row(" ", "https://blank-tenant.example", true, "oauth2"));
        rows.add(row("amitdev.local", KC, true, "oauth2"));
        tenants.loadAtStartup();

        assertThat(tenants.tenantOf(OTHER)).isNull();
        assertThat(tenants.tenantOf("https://none.example")).isNull();
        assertThat(tenants.tenantOf("https://blank-tenant.example")).isNull();
        assertThat(tenants.linkedTenants()).containsExactly("amitdev.local");
    }

    @Test
    @DisplayName("an issuer two tenants name gives no tenant, and startup names it at ERROR")
    void ambiguousIssuer() {
        rows.add(row("tenant.a", KC, true, "oauth2"));
        rows.add(row("tenant.b", KC, true, "oauth2"));
        tenants.loadAtStartup();

        assertThat(tenants.lookup(KC)).isEqualTo(new IssuerTenants.Lookup(null, IssuerTenants.Outcome.AMBIGUOUS));
        assertThat(tenants.tenantOf(KC)).isNull();
        assertThat(logs.list).anySatisfy(e -> {
            assertThat(e.getLevel()).isEqualTo(Level.ERROR);
            assertThat(e.getFormattedMessage()).contains(KC).contains("tenant.a").contains("tenant.b");
        });
    }

    @Test
    @DisplayName("never read: UNAVAILABLE and no tenants; a failed first read at startup throws")
    void neverRead() {
        org.mockito.Mockito.doThrow(new IllegalStateException("db down")).when(repository)
                .findByEnabledTrueAndAuthMode("oauth2");
        assertThat(tenants.available()).isFalse();
        assertThat(tenants.lookup(KC).outcome()).isEqualTo(IssuerTenants.Outcome.UNAVAILABLE);
        assertThat(tenants.linkedTenants()).isEmpty();
        assertThatThrownBy(() -> tenants.loadAtStartup()).isInstanceOf(IllegalStateException.class);
        assertThat(tenants.available()).isFalse();
    }

    @Test
    @DisplayName("the list is read again at most every few seconds, or right after a change")
    void refresh() {
        rows.add(row("amitdev.local", KC, true, "oauth2"));
        tenants.loadAtStartup();
        int afterStartup = reads.get();

        rows.clear();
        rows.add(row("amitdev.local", OTHER, true, "oauth2"));
        assertThat(tenants.tenantOf(KC)).as("still the list read moments ago").isEqualTo("amitdev.local");
        assertThat(reads.get()).isEqualTo(afterStartup);

        clock.advance(IssuerTenants.REFRESH.plusMillis(1));
        assertThat(tenants.tenantOf(KC)).as("read again after the refresh time").isNull();
        assertThat(tenants.tenantOf(OTHER)).isEqualTo("amitdev.local");
        assertThat(reads.get()).isEqualTo(afterStartup + 1);

        rows.clear();
        tenants.invalidate();
        assertThat(tenants.tenantOf(OTHER)).as("read again right after a change").isNull();
        assertThat(reads.get()).isEqualTo(afterStartup + 2);
    }

    @Test
    @DisplayName("a failed later read keeps the last good list, and isn't retried on every request")
    void staleIfError() {
        rows.add(row("amitdev.local", KC, true, "oauth2"));
        tenants.loadAtStartup();

        org.mockito.Mockito.doAnswer(inv -> {
            reads.incrementAndGet();
            throw new IllegalStateException("db down");
        }).when(repository).findByEnabledTrueAndAuthMode("oauth2");
        clock.advance(IssuerTenants.REFRESH.plusMillis(1));
        int before = reads.get();
        assertThat(tenants.tenantOf(KC)).isEqualTo("amitdev.local");
        assertThat(tenants.tenantOf(KC)).isEqualTo("amitdev.local");
        assertThat(reads.get()).as("one failed read, then a pause").isEqualTo(before + 1);
        assertThat(logs.list).filteredOn(e -> e.getLevel() == Level.WARN).hasSize(1);

        org.mockito.Mockito.doAnswer(inv -> List.copyOf(rows)).when(repository).findByEnabledTrueAndAuthMode("oauth2");
        rows.clear();
        rows.add(row("amitdev.local", OTHER, true, "oauth2"));
        clock.advance(IssuerTenants.REFRESH.plusMillis(1));
        assertThat(tenants.tenantOf(OTHER)).as("read again once it works").isEqualTo("amitdev.local");
        assertThat(tenants.tenantOf(KC)).isNull();
    }

    @Test
    @DisplayName("a retired issuer keeps its tenant until its grace window ends, then gives none")
    void retiredIssuerGraceWindow() {
        rows.add(row("amitdev.local", OTHER, true, "oauth2")); // the tenant moved from KC to OTHER
        tenants.loadAtStartup();
        tenants.holdRetiredIssuer(KC, "amitdev.local", clock.instant().plus(Duration.ofMinutes(30)));

        assertThat(tenants.tenantOf(KC)).isEqualTo("amitdev.local");
        assertThat(tenants.tenantOf(OTHER)).isEqualTo("amitdev.local");

        clock.advance(Duration.ofMinutes(30));
        assertThat(tenants.tenantOf(KC)).as("the window has ended").isNull();
        assertThat(tenants.tenantOf(OTHER)).isEqualTo("amitdev.local");
    }

    @Test
    @DisplayName("an issuer a tenant names now wins over a retired hold of the same issuer")
    void currentRowsWinOverHolds() {
        rows.add(row("tenant.b", KC, true, "oauth2"));
        tenants.loadAtStartup();
        tenants.holdRetiredIssuer(KC, "tenant.a", clock.instant().plus(Duration.ofMinutes(30)));
        assertThat(tenants.tenantOf(KC)).isEqualTo("tenant.b");
    }

    /** A clock the test moves by hand. */
    static final class MutableClock extends Clock {
        private Instant now;

        MutableClock(Instant start) {
            this.now = start;
        }

        void advance(Duration by) {
            now = now.plus(by);
        }

        @Override
        public ZoneId getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(ZoneId zone) {
            return this;
        }

        @Override
        public Instant instant() {
            return now;
        }
    }
}
