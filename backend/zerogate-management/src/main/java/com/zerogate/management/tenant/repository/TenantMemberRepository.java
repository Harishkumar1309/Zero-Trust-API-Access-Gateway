package com.zerogate.management.tenant.repository;

import com.zerogate.management.tenant.entity.TenantMemberEntity;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface TenantMemberRepository extends JpaRepository<TenantMemberEntity, UUID> {

    @Query("SELECT m FROM TenantMemberEntity m JOIN FETCH m.tenant WHERE m.user.id = :userId")
    List<TenantMemberEntity> findByUserIdWithTenant(UUID userId);

    @Query("SELECT m FROM TenantMemberEntity m JOIN FETCH m.user WHERE m.tenant.id = :tenantId")
    List<TenantMemberEntity> findByTenantIdWithUser(UUID tenantId);

    Optional<TenantMemberEntity> findByTenantIdAndUserId(UUID tenantId, UUID userId);

    boolean existsByTenantIdAndUserId(UUID tenantId, UUID userId);
}
