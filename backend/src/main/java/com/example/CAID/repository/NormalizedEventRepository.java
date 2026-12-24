package com.example.CAID.repository;

import com.example.CAID.entity.NormalizedEvent;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import java.time.Instant;
import java.util.Collection;
import java.util.List;

public interface NormalizedEventRepository extends JpaRepository<NormalizedEvent, String> {
    List<NormalizedEvent> findByIncidentIdOrderByTimestampAsc(String incidentId);
    List<NormalizedEvent> findByResolvedEntityIdAndTimestampBetweenOrderByTimestampAsc(String resolvedEntityId, Instant start, Instant end);
    List<NormalizedEvent> findByTimestampBetweenOrderByTimestampAsc(Instant start, Instant end);
    long countByRuleScoreGreaterThanEqualOrMlAnomalyScoreGreaterThanEqual(double ruleThreshold, double mlThreshold);
    long countBySuppressedByChangeIsNotNull();
    List<NormalizedEvent> findByIncidentIdIn(Collection<String> incidentIds);

    @Query("SELECT e FROM NormalizedEvent e WHERE e.timestamp BETWEEN :start AND :end "
            + "AND e.suppressedByChange IS NULL AND (e.ruleScore >= :rule OR e.mlAnomalyScore >= :ml)")
    List<NormalizedEvent> findSuspiciousBetween(@Param("start") Instant start, @Param("end") Instant end,
                                                @Param("rule") double rule, @Param("ml") double ml);

    @Query("SELECT e FROM NormalizedEvent e WHERE e.timestamp BETWEEN :start AND :end AND "
            + "(LOWER(e.action) LIKE '%login' OR LOWER(e.action) LIKE '%logon' OR LOWER(e.action) LIKE '%session.start' "
            + "OR LOWER(e.action) LIKE '%signin' OR LOWER(e.action) LIKE '%sign-in' OR LOWER(e.action) LIKE 'delete%policy' OR LOWER(e.action) LIKE '%getsecretvalue')")
    List<NormalizedEvent> findLoginsAndPolicyDeletes(@Param("start") Instant start, @Param("end") Instant end);

    @Query("SELECT e.timestamp, e.metricsJson FROM NormalizedEvent e WHERE e.resolvedEntityId = :user AND e.targetAssetId = :asset "
            + "AND e.timestamp BETWEEN :start AND :end" + NORMAL_ONLY)
    List<Object[]> earlierVolumes(@Param("user") String user, @Param("asset") String asset,
                                  @Param("start") Instant start, @Param("end") Instant end);

    boolean existsByResolvedEntityIdAndSourceIpAndOutcomeAndTimestampBefore(
            String resolvedEntityId, String sourceIp, String outcome, Instant before);

    // History used for the ML inputs. Every row starts with the user's entity ID.
    // Events in an incident are left out, or an attacker's address would soon look usual.
    // Marking the incident as a false positive puts them back.
    String NORMAL_ONLY = " AND (e.incidentId IS NULL OR e.incidentId IN "
            + "(SELECT i.incidentId FROM Incident i WHERE i.status = 'FALSE_POSITIVE')) ";

    @Query("SELECT e.resolvedEntityId, MIN(e.timestamp) FROM NormalizedEvent e WHERE e.resolvedEntityId IN :users"
            + NORMAL_ONLY + "GROUP BY e.resolvedEntityId")
    List<Object[]> firstSeenByUser(@Param("users") Collection<String> users);

    @Query("SELECT e.resolvedEntityId, e.sourceIp, MIN(e.timestamp) FROM NormalizedEvent e WHERE e.resolvedEntityId IN :users "
            + "AND e.sourceIp IS NOT NULL" + NORMAL_ONLY + "GROUP BY e.resolvedEntityId, e.sourceIp")
    List<Object[]> firstSeenByUserAndIp(@Param("users") Collection<String> users);

    @Query("SELECT e.resolvedEntityId, e.targetAssetId, MIN(e.timestamp) FROM NormalizedEvent e WHERE e.resolvedEntityId IN :users"
            + NORMAL_ONLY + "GROUP BY e.resolvedEntityId, e.targetAssetId")
    List<Object[]> firstSeenByUserAndAsset(@Param("users") Collection<String> users);

    @Query("SELECT e.resolvedEntityId, COUNT(e) FROM NormalizedEvent e WHERE e.resolvedEntityId IN :users "
            + "AND e.timestamp < :before" + NORMAL_ONLY + "GROUP BY e.resolvedEntityId")
    List<Object[]> countBefore(@Param("users") Collection<String> users, @Param("before") Instant before);

    @Query("SELECT e.resolvedEntityId, e.timestamp, e.targetAssetId, e.action, e.outcome FROM NormalizedEvent e "
            + "WHERE e.resolvedEntityId IN :users AND e.timestamp BETWEEN :start AND :end")
    List<Object[]> activityBetween(@Param("users") Collection<String> users, @Param("start") Instant start, @Param("end") Instant end);

    @Query("SELECT e.resolvedEntityId, e.timestamp, e.metricsJson FROM NormalizedEvent e WHERE e.resolvedEntityId IN :users "
            + "AND e.timestamp BETWEEN :start AND :end AND e.metricsJson NOT LIKE '%\"bytes_out\":0.0,\"rows_read\":0.0%'" + NORMAL_ONLY)
    List<Object[]> volumesBetween(@Param("users") Collection<String> users, @Param("start") Instant start, @Param("end") Instant end);
}
