package com.example.CAID.repository;

import com.example.CAID.entity.NormalizedEvent;
import org.springframework.data.jpa.repository.JpaRepository;
import java.time.Instant;
import java.util.List;

public interface NormalizedEventRepository extends JpaRepository<NormalizedEvent, String> {
    List<NormalizedEvent> findByIncidentIdOrderByTimestampAsc(String incidentId);
    List<NormalizedEvent> findByResolvedEntityIdAndTimestampBetweenOrderByTimestampAsc(String resolvedEntityId, Instant start, Instant end);
    List<NormalizedEvent> findByTimestampBetweenOrderByTimestampAsc(Instant start, Instant end);
    long countByRuleScoreGreaterThanEqualOrMlAnomalyScoreGreaterThanEqual(double ruleThreshold, double mlThreshold);
    long countBySuppressedByChangeIsNotNull();
}
