package com.securevault.repository;

import com.securevault.model.Device;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.Optional;

@Repository
public interface DeviceRepository extends JpaRepository<Device, String> {

    List<Device> findByUserIdOrderByLastSeenDesc(String userId);

    List<Device> findByUserId(String userId);

    Optional<Device> findByDeviceIdAndUserId(String deviceId, String userId);

    Optional<Device> findFirstByUserIdAndDeviceOsAndDeviceName(String userId, String deviceOs, String deviceName);

    Optional<Device> findFirstByUserIdAndBrowserInfo(String userId, String browserInfo);

    long countByUserId(String userId);

    void deleteByUserId(String userId);
}
