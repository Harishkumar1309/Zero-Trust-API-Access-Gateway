package com.zerogate.management.policy.repository;

import com.zerogate.management.policy.entity.PolicyEntity;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import java.util.Collection;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface PolicyRepository extends JpaRepository<PolicyEntity, UUID> {

    @Query("SELECT p FROM PolicyEntity p JOIN FETCH p.tenant ORDER BY p.priority DESC, p.name ASC")
    List<PolicyEntity> findAllWithTenant();

    @Query("SELECT p FROM PolicyEntity p JOIN FETCH p.tenant WHERE p.tenant.id IN :tenantIds ORDER BY p.priority DESC, p.name ASC")
    List<PolicyEntity> findByTenantIds(Collection<UUID> tenantIds);

    @Query("SELECT p FROM PolicyEntity p JOIN FETCH p.tenant WHERE p.id = :id")
    Optional<PolicyEntity> findByIdWithTenant(UUID id);

    List<PolicyEntity> findByTenantIdAndEnabledTrueOrderByPriorityDesc(UUID tenantId);

    boolean existsByTenantIdAndName(UUID tenantId, String name);

    long countByEnabledTrue();

    long countByTenantIdInAndEnabledTrue(Collection<UUID> tenantIds);
}
