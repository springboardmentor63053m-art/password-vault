package com.securevault.service;

import com.securevault.model.Device;
import com.securevault.model.User;
import com.securevault.repository.DeviceRepository;
import com.securevault.util.DeviceAndLocationDetector;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.LocalDateTime;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

@Service
public class DeviceService {

    private final DeviceRepository deviceRepository;
    private final DeviceIdentifierService deviceIdentifierService;

    public DeviceService(DeviceRepository deviceRepository, DeviceIdentifierService deviceIdentifierService) {
        this.deviceRepository = deviceRepository;
        this.deviceIdentifierService = deviceIdentifierService;
    }

    /**
     * Resolves an existing device record or registers a new device for the user.
     * Avoids duplicate records for the same device where identification is reliable.
     */
    @Transactional
    public Device resolveOrRegisterDevice(User user, String clientIp, String userAgent, String deviceIdentifier) {
        String cleanDeviceId = deviceIdentifierService.normalizeDeviceId(deviceIdentifier);

        String os = DeviceAndLocationDetector.detectOperatingSystem(userAgent);
        String browser = DeviceAndLocationDetector.detectBrowser(userAgent);
        String deviceType = ("Android".equalsIgnoreCase(os) || "iOS".equalsIgnoreCase(os)) ? "Mobile" : "Desktop";
        String deviceName = browser + " on " + os;

        LocalDateTime now = LocalDateTime.now();
        Device device = null;

        // 1. Try finding device by explicit deviceId cookie for this user
        if (cleanDeviceId != null && cleanDeviceId.length() == 36) {
            Optional<Device> existingOpt = deviceRepository.findByDeviceIdAndUserId(cleanDeviceId, user.getId());
            if (existingOpt.isPresent()) {
                device = existingOpt.get();
            }
        }

        // 2. If not found by deviceId, deduplicate by reliable OS and deviceName for this user
        if (device == null && !"Unknown".equalsIgnoreCase(os) && !"Other / Unknown".equalsIgnoreCase(browser)) {
            Optional<Device> matchOpt = deviceRepository.findFirstByUserIdAndDeviceOsAndDeviceName(user.getId(), os, deviceName);
            if (matchOpt.isPresent()) {
                device = matchOpt.get();
            }
        }

        if (device != null) {
            // Update last_seen on subsequent logins or activity
            device.setLastSeen(now);
            if (clientIp != null && !clientIp.isBlank()) {
                device.setIpAddress(clientIp);
            }
            if (userAgent != null && !userAgent.isBlank()) {
                device.setBrowserInfo(userAgent);
            }
            device.setDeviceName(deviceName);
            device.setDeviceOs(os);
            device.setDeviceType(deviceType);
            return deviceRepository.save(device);
        }

        // 3. Register a new device
        String newDeviceId = (cleanDeviceId != null && cleanDeviceId.length() == 36)
                ? cleanDeviceId
                : UUID.randomUUID().toString();

        device = new Device();
        device.setDeviceId(newDeviceId);
        device.setUserId(user.getId());
        device.setDeviceName(deviceName);
        device.setDeviceType(deviceType);
        device.setDeviceOs(os);
        device.setBrowserInfo(userAgent != null ? userAgent : "");
        device.setIpAddress((clientIp != null && !clientIp.isBlank()) ? clientIp : "127.0.0.1");
        device.setFirstSeen(now);
        device.setLastSeen(now);
        device.setIsTrusted(false);
        device.setIsRecognized(true);

        return deviceRepository.save(device);
    }

    /**
     * Lists all registered devices strictly scoped to the authenticated user.
     */
    @Transactional(readOnly = true)
    public List<Device> getDevicesForUser(String userId) {
        return deviceRepository.findByUserIdOrderByLastSeenDesc(userId);
    }

    /**
     * Updates trust status for a user's device.
     */
    @Transactional
    public Device updateDeviceTrust(String userId, String deviceId, boolean isTrusted) {
        String cleanId = deviceIdentifierService.normalizeDeviceId(deviceId);
        Device device = deviceRepository.findByDeviceIdAndUserId(cleanId, userId)
                .orElseThrow(() -> new IllegalArgumentException("Device not found or not registered to your account."));
        device.setIsTrusted(isTrusted);
        return deviceRepository.save(device);
    }

    /**
     * Unregisters/removes a device for the user.
     * Sessions referencing this device will automatically have device_id set to NULL.
     */
    @Transactional
    public void removeDevice(String userId, String deviceId) {
        String cleanId = deviceIdentifierService.normalizeDeviceId(deviceId);
        Device device = deviceRepository.findByDeviceIdAndUserId(cleanId, userId)
                .orElseThrow(() -> new IllegalArgumentException("Device not found or not registered to your account."));
        deviceRepository.delete(device);
    }
}
