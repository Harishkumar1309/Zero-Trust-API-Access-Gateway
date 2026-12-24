package com.zerogate.management.routing.repository;

import com.zerogate.management.routing.entity.GatewayRouteEntity;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import java.util.Collection;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface GatewayRouteRepository extends JpaRepository<GatewayRouteEntity, UUID> {

    @Query("SELECT r FROM GatewayRouteEntity r JOIN FETCH r.tenant ORDER BY r.routeName ASC")
    List<GatewayRouteEntity> findAllWithTenant();

    @Query("SELECT r FROM GatewayRouteEntity r JOIN FETCH r.tenant WHERE r.tenant.id IN :tenantIds ORDER BY r.routeName ASC")
    List<GatewayRouteEntity> findByTenantIds(Collection<UUID> tenantIds);

    @Query("SELECT r FROM GatewayRouteEntity r JOIN FETCH r.tenant WHERE r.id = :id")
    Optional<GatewayRouteEntity> findByIdWithTenant(UUID id);

    boolean existsByPathPattern(String pathPattern);

    long countByEnabledTrue();

    long countByTenantIdInAndEnabledTrue(Collection<UUID> tenantIds);
}
