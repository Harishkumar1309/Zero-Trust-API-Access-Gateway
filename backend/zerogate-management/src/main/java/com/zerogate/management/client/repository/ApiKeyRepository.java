package com.zerogate.management.client.repository;

import com.zerogate.management.client.entity.ApiKeyEntity;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface ApiKeyRepository extends JpaRepository<ApiKeyEntity, UUID> {

    List<ApiKeyEntity> findByClientIdOrderByCreatedAtDesc(UUID clientId);

    Optional<ApiKeyEntity> findByIdAndClientId(UUID id, UUID clientId);

    @Query("SELECT k FROM ApiKeyEntity k JOIN FETCH k.client c JOIN FETCH c.tenant WHERE k.status = 'ACTIVE'")
    List<ApiKeyEntity> findAllActiveWithClientAndTenant();
}
