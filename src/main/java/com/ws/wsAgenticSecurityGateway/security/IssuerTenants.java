package com.ws.wsAgenticSecurityGateway.security;

import com.ws.wsAgenticSecurityGateway.authConfig.entity.GatewayAuthConfigEntity;
import com.ws.wsAgenticSecurityGateway.authConfig.repository.GatewayAuthConfigRepository;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.locks.ReentrantLock;

/**
 * Which tenant each sign-in issuer belongs to, read from the tenants' sign-in settings: the one source every door uses
 * to put a signed-in request in its tenant (M0b, step 4).
 *
 * <p>An issuer is linked to a tenant by an enabled sign-in row in mode {@code oauth2} that names it. An issuer counts
 * only when exactly one tenant names it: none, or more than one, gives no tenant, and the door refuses the request
 * rather than guessing.
 *
 * <p>The list is read at startup, before the gateway takes requests, and again at most every {@value #REFRESH_SECONDS}
 * seconds, or right after a change to the sign-in settings. If a later read fails, the last good list is kept; only a
 * list that was never read reports {@link Outcome#UNAVAILABLE}. During an issuer change's grace window, the old issuer
 * keeps its tenant until the window ends, so people still signed in with it aren't refused mid-window.
 */
@Slf4j
@Component
public class IssuerTenants {

    static final long REFRESH_SECONDS = 5;
    static final Duration REFRESH = Duration.ofSeconds(REFRESH_SECONDS);
    static final String SIGN_IN_MODE = "oauth2";

    /** How a lookup went. */
    public enum Outcome {
        /** Exactly one tenant names the issuer. */
        ONE,
        /** No tenant names the issuer. */
        NONE,
        /** More than one tenant names the issuer. */
        AMBIGUOUS,
        /** The sign-in settings have never been read. */
        UNAVAILABLE
    }

    /** The tenant of an issuer, set only when {@link Outcome#ONE}. */
    public record Lookup(String tenant, Outcome outcome) {
        public boolean found() {
            return outcome == Outcome.ONE;
        }
    }

    private record Snapshot(Map<String, Set<String>> byIssuer, Set<String> tenants) {
    }

    private record Held(String tenant, Instant until) {
    }

    private final GatewayAuthConfigRepository repository;
    private final Clock clock;
    private final ReentrantLock reading = new ReentrantLock();
    private final Map<String, Held> retired = new ConcurrentHashMap<>();
    /** Bumped by every change to the sign-in settings; a list read before the latest bump is out of date. */
    private final AtomicLong changes = new AtomicLong();

    private volatile Snapshot snapshot;      // null until the first good read
    private volatile long readAtChange = -1; // the change count when the current list was read
    private volatile Instant nextRead = Instant.MIN;
    private volatile boolean failing;

    @Autowired
    public IssuerTenants(GatewayAuthConfigRepository repository) {
        this(repository, Clock.systemUTC());
    }

    IssuerTenants(GatewayAuthConfigRepository repository, Clock clock) {
        this.repository = repository;
        this.clock = clock;
    }

    /**
     * The first read, at startup. Throws when the sign-in settings can't be read, so the gateway doesn't start without
     * knowing its tenants. Names, at ERROR, any issuer that more than one tenant names: requests signed by it are
     * refused until only one tenant names it.
     */
    public void loadAtStartup() {
        reading.lock();
        try {
            long change = changes.get();
            Snapshot read = read();
            keep(read, change);
            read.byIssuer().forEach((issuer, tenants) -> {
                if (tenants.size() > 1) {
                    log.error("The sign-in issuer {} is named by more than one tenant {}: requests signed by it are "
                            + "refused until only one tenant's sign-in settings name it", issuer, tenants);
                }
            });
            log.info("Sign-in issuers linked to tenants: {} issuer(s), {} tenant(s)", read.byIssuer().size(),
                    read.tenants().size());
        } finally {
            reading.unlock();
        }
    }

    /** The tenant an issuer belongs to, and how the lookup went. */
    public Lookup lookup(String issuer) {
        Snapshot current = current();
        if (current == null) {
            return new Lookup(null, Outcome.UNAVAILABLE);
        }
        if (issuer == null || issuer.isBlank()) {
            return new Lookup(null, Outcome.NONE);
        }
        Set<String> tenants = current.byIssuer().get(issuer);
        if (tenants == null || tenants.isEmpty()) {
            Held held = retired.get(issuer);
            if (held != null) {
                if (clock.instant().isBefore(held.until())) {
                    return new Lookup(held.tenant(), Outcome.ONE);
                }
                retired.remove(issuer, held);
            }
            return new Lookup(null, Outcome.NONE);
        }
        if (tenants.size() > 1) {
            return new Lookup(null, Outcome.AMBIGUOUS);
        }
        return new Lookup(tenants.iterator().next(), Outcome.ONE);
    }

    /** The tenant an issuer belongs to, or {@code null} unless exactly one tenant names it. */
    public String tenantOf(String issuer) {
        Lookup found = lookup(issuer);
        return found.found() ? found.tenant() : null;
    }

    /** Every tenant with a working sign-in (an enabled oauth2 row naming an issuer); empty when never read. */
    public Set<String> linkedTenants() {
        Snapshot current = current();
        return current == null ? Set.of() : current.tenants();
    }

    /** Whether the sign-in settings have been read at least once. */
    public boolean available() {
        return current() != null;
    }

    /** The sign-in settings changed: the next lookup reads them again. */
    public void invalidate() {
        changes.incrementAndGet();
    }

    /**
     * Keeps a retired issuer's tenant until {@code until}: called when a tenant's issuer changes with a grace window,
     * during which the old issuer's sign-ins are still accepted.
     */
    public void holdRetiredIssuer(String oldIssuer, String tenant, Instant until) {
        if (oldIssuer == null || oldIssuer.isBlank() || tenant == null || tenant.isBlank() || until == null) {
            return;
        }
        retired.put(oldIssuer, new Held(tenant, until));
        log.info("The retired sign-in issuer {} keeps tenant {} until {}", oldIssuer, tenant, until);
    }

    private Snapshot current() {
        Snapshot current = snapshot;
        if (current != null && readAtChange == changes.get() && clock.instant().isBefore(nextRead)) {
            return current;
        }
        if (!reading.tryLock()) {
            return current; // another thread is reading; until it's done, the list we have stands
        }
        try {
            current = snapshot;
            boolean changed = readAtChange != changes.get();
            if (current != null && !changed && clock.instant().isBefore(nextRead)) {
                return current;
            }
            if (failing && !changed && clock.instant().isBefore(nextRead)) {
                return current; // the last read failed moments ago: don't read again on every request
            }
            long change = changes.get();
            try {
                keep(read(), change);
                if (failing) {
                    failing = false;
                    log.info("The sign-in settings can be read again");
                }
            } catch (RuntimeException e) {
                nextRead = clock.instant().plus(REFRESH);
                if (!failing) {
                    failing = true;
                    log.warn("The sign-in settings couldn't be read ({}); {}", e.getClass().getSimpleName(),
                            snapshot != null ? "the last list read stays in use" : "no tenant can be found yet");
                }
            }
            return snapshot;
        } finally {
            reading.unlock();
        }
    }

    private void keep(Snapshot read, long change) {
        snapshot = read;
        readAtChange = change;
        nextRead = clock.instant().plus(REFRESH);
    }

    private Snapshot read() {
        List<GatewayAuthConfigEntity> rows = repository.findByEnabledTrueAndAuthMode(SIGN_IN_MODE);
        Map<String, Set<String>> byIssuer = new LinkedHashMap<>();
        Set<String> tenants = new TreeSet<>();
        for (GatewayAuthConfigEntity row : rows == null ? List.<GatewayAuthConfigEntity>of() : rows) {
            if (row == null || !Boolean.TRUE.equals(row.getEnabled()) || !SIGN_IN_MODE.equals(row.getAuthMode())) {
                continue;
            }
            String issuer = row.getIssuerUri();
            String tenant = row.getWsTenantName();
            if (issuer == null || issuer.isBlank() || tenant == null || tenant.isBlank()) {
                continue;
            }
            byIssuer.computeIfAbsent(issuer, k -> new TreeSet<>()).add(tenant);
            tenants.add(tenant);
        }
        Map<String, Set<String>> frozen = new LinkedHashMap<>();
        byIssuer.forEach((k, v) -> frozen.put(k, Collections.unmodifiableSet(v)));
        return new Snapshot(Collections.unmodifiableMap(frozen), Collections.unmodifiableSet(tenants));
    }
}
