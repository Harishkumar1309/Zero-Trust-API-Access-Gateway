package com.zerogate.management.audit.repository;

import com.zerogate.management.audit.entity.SecurityEventEntity;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.JpaSpecificationExecutor;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import java.time.Instant;
import java.util.Collection;
import java.util.List;
import java.util.UUID;

public interface SecurityEventRepository extends JpaRepository<SecurityEventEntity, UUID>, JpaSpecificationExecutor<SecurityEventEntity> {

    long countByCreatedAtAfter(Instant since);

    long countByDecisionAndCreatedAtAfter(String decision, Instant since);

    long countByTenantIdInAndCreatedAtAfter(Collection<UUID> tenantIds, Instant since);

    long countByTenantIdInAndDecisionAndCreatedAtAfter(Collection<UUID> tenantIds, String decision, Instant since);

    boolean existsByStreamRecordId(String streamRecordId);

    List<SecurityEventEntity> findByCreatedAtAfterOrderByCreatedAtAsc(Instant since);

    List<SecurityEventEntity> findByTenantIdInAndCreatedAtAfterOrderByCreatedAtAsc(Collection<UUID> tenantIds, Instant since);

    @Query("SELECT e.decision, COUNT(e) FROM SecurityEventEntity e WHERE e.createdAt >= :since GROUP BY e.decision")
    List<Object[]> countByDecisionSince(@Param("since") Instant since);

    @Query("SELECT e.decision, COUNT(e) FROM SecurityEventEntity e WHERE e.tenantId IN :tenantIds AND e.createdAt >= :since GROUP BY e.decision")
    List<Object[]> countByDecisionAndTenantIdsSince(@Param("tenantIds") Collection<UUID> tenantIds, @Param("since") Instant since);

    @Query("SELECT e.httpMethod, COUNT(e) FROM SecurityEventEntity e WHERE e.httpMethod IS NOT NULL AND e.createdAt >= :since GROUP BY e.httpMethod")
    List<Object[]> countByHttpMethodSince(@Param("since") Instant since);

    @Query("SELECT e.httpMethod, COUNT(e) FROM SecurityEventEntity e WHERE e.httpMethod IS NOT NULL AND e.tenantId IN :tenantIds AND e.createdAt >= :since GROUP BY e.httpMethod")
    List<Object[]> countByHttpMethodAndTenantIdsSince(@Param("tenantIds") Collection<UUID> tenantIds, @Param("since") Instant since);

    @Query("SELECT e.eventType, COUNT(e) FROM SecurityEventEntity e WHERE e.createdAt >= :since GROUP BY e.eventType ORDER BY COUNT(e) DESC")
    List<Object[]> countByEventTypeSince(@Param("since") Instant since);

    @Query("SELECT e.eventType, COUNT(e) FROM SecurityEventEntity e WHERE e.tenantId IN :tenantIds AND e.createdAt >= :since GROUP BY e.eventType ORDER BY COUNT(e) DESC")
    List<Object[]> countByEventTypeAndTenantIdsSince(@Param("tenantIds") Collection<UUID> tenantIds, @Param("since") Instant since);

    @Query("SELECT e.clientId, COUNT(e) FROM SecurityEventEntity e WHERE e.clientId IS NOT NULL AND e.createdAt >= :since GROUP BY e.clientId ORDER BY COUNT(e) DESC")
    List<Object[]> countByClientSince(@Param("since") Instant since);

    @Query("SELECT e.clientId, COUNT(e), SUM(CASE WHEN e.decision <> 'ALLOW' THEN 1 ELSE 0 END) "
            + "FROM SecurityEventEntity e "
            + "WHERE e.clientId IS NOT NULL AND e.createdAt >= :since "
            + "GROUP BY e.clientId ORDER BY COUNT(e) DESC")
    List<Object[]> countTopClientsSince(@Param("since") Instant since, Pageable pageable);

    @Query("SELECT e.clientId, COUNT(e), SUM(CASE WHEN e.decision <> 'ALLOW' THEN 1 ELSE 0 END) "
            + "FROM SecurityEventEntity e "
            + "WHERE e.clientId IS NOT NULL AND e.tenantId IN :tenantIds AND e.createdAt >= :since "
            + "GROUP BY e.clientId ORDER BY COUNT(e) DESC")
    List<Object[]> countTopClientsAndTenantIdsSince(@Param("tenantIds") Collection<UUID> tenantIds, @Param("since") Instant since, Pageable pageable);

    /**
     * PostgreSQL-specific UTC hourly traffic bucketing to avoid loading raw
     * security_events rows into JVM memory for dashboard charts.
     * Uses date_trunc(field, timestamptz, 'UTC') so PostgreSQL returns a timezone-aware
     * UTC instant immune to session/JVM timezone offsets.
     */
    @Query(value = "SELECT date_trunc('hour', e.created_at, 'UTC') AS bucket_ts, "
            + "e.decision, COUNT(*) AS cnt "
            + "FROM security_events e "
            + "WHERE e.created_at >= :since "
            + "GROUP BY bucket_ts, e.decision "
            + "ORDER BY bucket_ts ASC", nativeQuery = true)
    List<Object[]> countHourlyTrafficSince(@Param("since") Instant since);

    @Query(value = "SELECT date_trunc('hour', e.created_at, 'UTC') AS bucket_ts, "
            + "e.decision, COUNT(*) AS cnt "
            + "FROM security_events e "
            + "WHERE e.tenant_id IN (:tenantIds) AND e.created_at >= :since "
            + "GROUP BY bucket_ts, e.decision "
            + "ORDER BY bucket_ts ASC", nativeQuery = true)
    List<Object[]> countHourlyTrafficAndTenantIdsSince(@Param("tenantIds") Collection<UUID> tenantIds, @Param("since") Instant since);
}
