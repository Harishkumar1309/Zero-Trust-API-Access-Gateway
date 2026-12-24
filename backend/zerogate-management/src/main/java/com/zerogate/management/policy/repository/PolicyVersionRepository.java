package com.zerogate.management.policy.repository;

import com.zerogate.management.policy.entity.PolicyVersionEntity;
import org.springframework.data.jpa.repository.JpaRepository;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface PolicyVersionRepository extends JpaRepository<PolicyVersionEntity, UUID> {
    List<PolicyVersionEntity> findByPolicyIdOrderByVersionDesc(UUID policyId);
    Optional<PolicyVersionEntity> findByPolicyIdAndVersion(UUID policyId, int version);
}
