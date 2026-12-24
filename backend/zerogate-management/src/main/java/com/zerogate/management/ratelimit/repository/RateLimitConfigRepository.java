package com.zerogate.management.ratelimit.repository;

import com.zerogate.management.ratelimit.entity.RateLimitConfigEntity;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import java.util.Collection;
import java.util.List;
import java.util.UUID;

public interface RateLimitConfigRepository extends JpaRepository<RateLimitConfigEntity, UUID> {

    @Query("SELECT rl FROM RateLimitConfigEntity rl JOIN FETCH rl.tenant LEFT JOIN FETCH rl.client LEFT JOIN FETCH rl.route ORDER BY rl.createdAt DESC")
    List<RateLimitConfigEntity> findAllWithRelations();

    @Query("SELECT rl FROM RateLimitConfigEntity rl JOIN FETCH rl.tenant LEFT JOIN FETCH rl.client LEFT JOIN FETCH rl.route WHERE rl.tenant.id IN :tenantIds ORDER BY rl.createdAt DESC")
    List<RateLimitConfigEntity> findByTenantIdsWithRelations(Collection<UUID> tenantIds);
}
