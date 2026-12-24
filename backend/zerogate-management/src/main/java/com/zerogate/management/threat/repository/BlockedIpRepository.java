package com.zerogate.management.threat.repository;

import com.zerogate.management.threat.entity.BlockedIpEntity;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import java.time.Instant;
import java.util.List;
import java.util.UUID;

public interface BlockedIpRepository extends JpaRepository<BlockedIpEntity, UUID> {

    @Query("SELECT b FROM BlockedIpEntity b WHERE b.expiresAt IS NULL OR b.expiresAt > :now ORDER BY b.createdAt DESC")
    List<BlockedIpEntity> findActive(Instant now);

    @Query("SELECT COUNT(b) FROM BlockedIpEntity b WHERE b.expiresAt IS NULL OR b.expiresAt > :now")
    long countActive(Instant now);

    @Query("SELECT COUNT(b) FROM BlockedIpEntity b WHERE b.tenantId IN :tenantIds AND (b.expiresAt IS NULL OR b.expiresAt > :now)")
    long countActiveByTenantIds(java.util.Collection<UUID> tenantIds, Instant now);

    List<BlockedIpEntity> findAllByOrderByCreatedAtDesc();
}
