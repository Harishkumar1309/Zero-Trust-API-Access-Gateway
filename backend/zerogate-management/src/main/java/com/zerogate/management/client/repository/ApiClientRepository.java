package com.zerogate.management.client.repository;

import com.zerogate.management.client.entity.ApiClientEntity;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import java.util.Collection;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface ApiClientRepository extends JpaRepository<ApiClientEntity, UUID> {

    @Query("SELECT c FROM ApiClientEntity c JOIN FETCH c.tenant WHERE c.tenant.id IN :tenantIds ORDER BY c.createdAt DESC")
    List<ApiClientEntity> findByTenantIds(Collection<UUID> tenantIds);

    @Query("SELECT c FROM ApiClientEntity c JOIN FETCH c.tenant ORDER BY c.createdAt DESC")
    List<ApiClientEntity> findAllWithTenant();

    @Query("SELECT c FROM ApiClientEntity c JOIN FETCH c.tenant WHERE c.id = :id")
    Optional<ApiClientEntity> findByIdWithTenant(UUID id);

    Optional<ApiClientEntity> findByClientIdentifier(String clientIdentifier);

    boolean existsByClientIdentifier(String clientIdentifier);

    long countByStatus(String status);
    long countByStatusAndTenantIdIn(String status, Collection<UUID> tenantIds);
}
