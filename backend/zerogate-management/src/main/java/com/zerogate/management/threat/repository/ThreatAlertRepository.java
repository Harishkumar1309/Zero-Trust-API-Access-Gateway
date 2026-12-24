package com.zerogate.management.threat.repository;

import com.zerogate.management.threat.entity.ThreatAlertEntity;
import org.springframework.data.jpa.repository.JpaRepository;
import java.time.Instant;
import java.util.Collection;
import java.util.List;
import java.util.UUID;

public interface ThreatAlertRepository extends JpaRepository<ThreatAlertEntity, UUID> {
    List<ThreatAlertEntity> findAllByOrderByCreatedAtDesc();
    List<ThreatAlertEntity> findByTenantIdInOrderByCreatedAtDesc(Collection<UUID> tenantIds);
    long countByStatus(String status);
    long countByStatusAndTenantIdIn(String status, Collection<UUID> tenantIds);
    long countByCreatedAtAfter(Instant since);
}
