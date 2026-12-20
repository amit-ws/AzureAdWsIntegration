package com.ws.wsAgenticSecurityGateway.intent.pack;

import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.util.List;
import java.util.UUID;

/** A config pack item's history, only ever added to. */
public interface IntentPackEventRepository extends JpaRepository<IntentPackEventEntity, UUID> {

    /** One item's entries, newest first. */
    @Query("select e from IntentPackEventEntity e where e.wsTenantName = :tenant and e.itemId = :item "
            + "order by e.at desc, e.itemVersion desc, e.id desc")
    List<IntentPackEventEntity> history(@Param("tenant") String tenant, @Param("item") UUID item, Pageable page);
}
