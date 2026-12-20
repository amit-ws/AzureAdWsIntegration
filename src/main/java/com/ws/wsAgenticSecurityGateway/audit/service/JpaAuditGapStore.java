package com.ws.wsAgenticSecurityGateway.audit.service;

import com.ws.wsAgenticSecurityGateway.audit.entity.AuditWriteGapEntity;
import com.ws.wsAgenticSecurityGateway.audit.repository.AuditWriteGapRepository;
import jakarta.annotation.PostConstruct;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.UUID;

/** The lost-record counts in the database (build order step 56), in UTC. */
@Slf4j
@Component
public class JpaAuditGapStore implements AuditGapTracker.Store {

    private final AuditWriteGapRepository repository;

    public JpaAuditGapStore(AuditWriteGapRepository repository) {
        this.repository = repository;
    }

    /**
     * Counts are added under a unique key; without it they can't be stored, and stay in memory only. Said loudly at
     * startup instead of refusing to start: the gateway still counts and reports every loss while it runs.
     */
    @PostConstruct
    void checkKey() {
        try {
            if (repository.countMinuteKey() != 1) {
                log.error("The audit_write_gap table is missing its unique key uk_audit_write_gap_minute; lost-record "
                        + "counts can't be stored and are kept in memory only");
            }
        } catch (RuntimeException e) {
            log.warn("The lost-record table couldn't be checked at startup ({})", e.getClass().getSimpleName());
        }
    }

    @Override
    public void add(AuditGapTracker.Count c) {
        repository.addCount(UUID.randomUUID(), c.tenant(), utc(c.minute()), c.reason().name(), c.count(),
                utc(c.firstAt() != null ? c.firstAt() : c.minute()), utc(c.lastAt() != null ? c.lastAt() : c.minute()));
    }

    @Override
    public List<AuditGapTracker.Count> between(Collection<String> tenants, Instant from, Instant to) {
        List<AuditGapTracker.Count> out = new ArrayList<>();
        for (AuditWriteGapEntity row : repository.findByWsTenantNameInAndGapMinuteBetween(tenants, utc(from), utc(to))) {
            AuditGapTracker.Reason reason = reason(row.getReason());
            if (reason == null) {
                continue; // a reason this gateway doesn't know (a newer one wrote it): not shown as another
            }
            out.add(new AuditGapTracker.Count(row.getWsTenantName(), instant(row.getGapMinute()), reason,
                    row.getLostCount(), instant(row.getFirstAt()), instant(row.getLastAt())));
        }
        return out;
    }

    private static AuditGapTracker.Reason reason(String name) {
        try {
            return AuditGapTracker.Reason.valueOf(name);
        } catch (RuntimeException e) {
            return null;
        }
    }

    private static LocalDateTime utc(Instant at) {
        return LocalDateTime.ofInstant(at, ZoneOffset.UTC);
    }

    private static Instant instant(LocalDateTime at) {
        return at != null ? at.toInstant(ZoneOffset.UTC) : null;
    }
}
