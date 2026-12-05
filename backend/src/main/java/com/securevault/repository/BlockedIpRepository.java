package com.securevault.repository;

import com.securevault.model.BlockedIp;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.Optional;

@Repository
public interface BlockedIpRepository extends JpaRepository<BlockedIp, Long> {
    Optional<BlockedIp> findByIpAddressAndIsActiveTrue(String ipAddress);
    Optional<BlockedIp> findByIpAddress(String ipAddress);
    List<BlockedIp> findByIsActiveTrue();
    boolean existsByIpAddressAndIsActiveTrue(String ipAddress);
}
