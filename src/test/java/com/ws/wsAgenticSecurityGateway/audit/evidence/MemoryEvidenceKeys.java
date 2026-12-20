package com.ws.wsAgenticSecurityGateway.audit.evidence;

import org.springframework.dao.DataIntegrityViolationException;

import java.time.LocalDateTime;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * The report-signing key table in memory, for tests (build order step 57): one ACTIVE key per tenant, as the table's
 * unique key allows; retiring erases the private part.
 */
public final class MemoryEvidenceKeys {

    /** The rows, by id. */
    public final Map<String, EvidenceKeyEntity> rows = new LinkedHashMap<>();
    /** The repository over the rows. */
    public final EvidenceKeyRepository repository = mock(EvidenceKeyRepository.class);

    /** The signing keys service over these rows, without transactions, for tests in other packages. */
    public EvidenceKeyService service(com.ws.wsAgenticSecurityGateway.common.crypto.SecretCryptoService crypto,
                                      java.time.Clock clock) {
        return new EvidenceKeyService(repository, crypto,
                org.springframework.transaction.support.TransactionOperations.withoutTransaction(), clock);
    }

    public MemoryEvidenceKeys() {
        when(repository.findFirstByWsTenantNameAndStatus(any(), any())).thenAnswer(inv -> rows.values().stream()
                .filter(r -> r.getWsTenantName().equals(inv.getArgument(0)) && r.getStatus().equals(inv.getArgument(1)))
                .findFirst());
        when(repository.findByIdAndWsTenantName(any(), any())).thenAnswer(inv -> Optional
                .ofNullable(rows.get((String) inv.getArgument(0)))
                .filter(r -> r.getWsTenantName().equals(inv.getArgument(1))));
        when(repository.findByWsTenantNameOrderByCreatedAtDesc(any())).thenAnswer(inv -> rows.values().stream()
                .filter(r -> r.getWsTenantName().equals(inv.getArgument(0)))
                .sorted(Comparator.comparing(EvidenceKeyEntity::getCreatedAt).reversed()
                        .thenComparing(EvidenceKeyEntity::getId, Comparator.reverseOrder()))
                .toList());
        when(repository.saveAndFlush(any())).thenAnswer(inv -> {
            EvidenceKeyEntity e = inv.getArgument(0);
            boolean taken = EvidenceKeyEntity.ACTIVE.equals(e.getStatus()) && rows.values().stream()
                    .anyMatch(r -> r != e && r.getWsTenantName().equals(e.getWsTenantName())
                            && EvidenceKeyEntity.ACTIVE.equals(r.getStatus()));
            if (taken) {
                throw new DataIntegrityViolationException(EvidenceKeyEntity.ONE_ACTIVE);
            }
            rows.put(e.getId(), e);
            return e;
        });
        when(repository.retire(any(), any(), any(), any())).thenAnswer(inv -> {
            EvidenceKeyEntity e = rows.get((String) inv.getArgument(0));
            if (e == null || !e.getWsTenantName().equals(inv.getArgument(1))
                    || !EvidenceKeyEntity.ACTIVE.equals(e.getStatus())) {
                return 0;
            }
            e.setStatus(EvidenceKeyEntity.RETIRED);
            e.setActiveSlot(null);
            e.setPrivateSealed(null);
            e.setRetiredAt((LocalDateTime) inv.getArgument(2));
            e.setRetiredBy(inv.getArgument(3));
            return 1;
        });
    }
}
