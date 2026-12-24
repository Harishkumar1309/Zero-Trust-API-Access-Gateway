package com.zerogate.management.audit.repository;

import com.zerogate.management.audit.entity.SecurityEventEntity;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.JpaSpecificationExecutor;
import org.springframework.data.jpa.repository.Query;
import java.time.Instant;
import java.util.Collection;
import java.util.List;
import java.util.UUID;

public interface SecurityEventRepository extends JpaRepository<SecurityEventEntity, UUID>, JpaSpecificationExecutor<SecurityEventEntity> {

    long countByCreatedAtAfter(Instant since);

    long countByDecisionAndCreatedAtAfter(String decision, Instant since);

    long countByTenantIdInAndCreatedAtAfter(Collection<UUID> tenantIds, Instant since);

    long countByTenantIdInAndDecisionAndCreatedAtAfter(Collection<UUID> tenantIds, String decision, Instant since);

    List<SecurityEventEntity> findByCreatedAtAfterOrderByCreatedAtAsc(Instant since);

    List<SecurityEventEntity> findByTenantIdInAndCreatedAtAfterOrderByCreatedAtAsc(Collection<UUID> tenantIds, Instant since);

    @Query("SELECT e.httpMethod, COUNT(e) FROM SecurityEventEntity e WHERE e.httpMethod IS NOT NULL AND e.createdAt >= :since GROUP BY e.httpMethod")
    List<Object[]> countByHttpMethodSince(Instant since);

    @Query("SELECT e.eventType, COUNT(e) FROM SecurityEventEntity e WHERE e.createdAt >= :since GROUP BY e.eventType ORDER BY COUNT(e) DESC")
    List<Object[]> countByEventTypeSince(Instant since);

    @Query("SELECT e.clientId, COUNT(e) FROM SecurityEventEntity e WHERE e.clientId IS NOT NULL AND e.createdAt >= :since GROUP BY e.clientId ORDER BY COUNT(e) DESC")
    List<Object[]> countByClientSince(Instant since);
}
