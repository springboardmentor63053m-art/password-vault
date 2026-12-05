package com.securevault.repository;

import com.securevault.model.SecurityEvent;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.time.LocalDateTime;
import java.util.List;

@Repository
public interface SecurityEventRepository extends JpaRepository<SecurityEvent, String> {
    List<SecurityEvent> findByUserIdOrderByEventTimestampDesc(String userId);
    List<SecurityEvent> findByEventTypeOrderByEventTimestampDesc(String eventType);
    List<SecurityEvent> findTop100ByEventTypeOrderByEventTimestampDesc(String eventType);
    List<SecurityEvent> findByUserIdAndEventTypeOrderByEventTimestampDesc(String userId, String eventType);
    List<SecurityEvent> findByUserIdAndEventTypeAndResultOrderByEventTimestampDesc(String userId, String eventType, String result);
    long countByUserIdAndEventTypeAndResult(String userId, String eventType, String result);
    List<SecurityEvent> findByEventTimestampBetweenOrderByEventTimestampDesc(LocalDateTime start, LocalDateTime end);
    long countByEventTypeAndResult(String eventType, String result);
    long countByEventType(String eventType);
    long countByEventTypeIn(java.util.Collection<String> eventTypes);
    long countByEventTypeAndResultAndEventTimestampAfter(String eventType, String result, LocalDateTime timestamp);
    long countByEventTypeInAndEventTimestampAfter(java.util.Collection<String> eventTypes, LocalDateTime timestamp);
    List<SecurityEvent> findByEventTypeInAndEventTimestampAfter(java.util.Collection<String> eventTypes, LocalDateTime timestamp);
    List<SecurityEvent> findTop10BySourceIpOrderByEventTimestampDesc(String sourceIp);
}
