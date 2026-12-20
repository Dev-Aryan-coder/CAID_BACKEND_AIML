package com.example.CAID.service.correlation;

import com.example.CAID.entity.*;
import com.example.CAID.repository.*;
import com.example.CAID.service.ai.AiInvestigationClientService;
import com.example.CAID.service.normalization.VisibilityService;
import com.example.CAID.service.sse.SseService;
import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.ObjectMapper;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;

import java.time.Duration;
import java.time.Instant;
import java.util.*;

@Service
@RequiredArgsConstructor
public class CorrelationEngineService {

    private static final Map<String, Integer> STAGE_RANK = Map.of(
            "initial_access", 1,
            "execution", 2,
            "privilege_escalation", 3,
            "lateral_movement", 4,
            "exfiltration", 5
    );

    private final NormalizedEventRepository eventRepo;
    private final KnownChangeRepository changeRepo;
    private final AssetRegistryRepository assetRepo;
    private final IncidentRepository incidentRepo;
    private final VisibilityService visibilityService;
    private final AiInvestigationClientService aiClient;
    private final SseService sseService;
    private final ObjectMapper objectMapper;

    public List<Incident> correlateBatch(List<NormalizedEvent> events) {
        // 1. SUPPRESS via known_changes
        List<NormalizedEvent> suspicious = new ArrayList<>();
        for (NormalizedEvent ev : events) {
            List<KnownChange> changes = changeRepo
                    .findActiveChanges(ev.getResolvedEntityId(), ev.getTimestamp());
            if (!changes.isEmpty()) {
                ev.setSuppressedByChange(changes.get(0).getChangeId());
                continue;
            }
            // 2. FILTER
            if (ev.getRuleScore() >= 0.35 || ev.getMlAnomalyScore() >= 0.65) {
                suspicious.add(ev);
            }
        }
        eventRepo.saveAll(events);

        if (suspicious.isEmpty()) return List.of();
        suspicious.sort(Comparator.comparing(NormalizedEvent::getTimestamp));

        // 3. LINK (60-minute sliding window + shared entity, IP, or host pivot)
        List<List<NormalizedEvent>> clusters = new ArrayList<>();
        for (NormalizedEvent ev : suspicious) {
            boolean linked = false;
            for (List<NormalizedEvent> cluster : clusters) {
                NormalizedEvent last = cluster.get(cluster.size() - 1);
                if (Duration.between(last.getTimestamp(), ev.getTimestamp()).toMinutes() <= 60) {
                    boolean sharesPivot = cluster.stream().anyMatch(o ->
                            Objects.equals(ev.getResolvedEntityId(), o.getResolvedEntityId())
                            || (ev.getSourceIp() != null && Objects.equals(ev.getSourceIp(), o.getSourceIp()))
                            || (ev.getSourceHost() != null && Objects.equals(ev.getSourceHost(), o.getTargetAssetId()))
                    );
                    if (sharesPivot) {
                        cluster.add(ev);
                        linked = true;
                        break;
                    }
                }
            }
            if (!linked) {
                List<NormalizedEvent> nc = new ArrayList<>();
                nc.add(ev);
                clusters.add(nc);
            }
        }

        Map<String, Object> visReport = visibilityService.getVisibilityReport();
        double visibilityScore = ((Number) visReport.get("score")).doubleValue();
        @SuppressWarnings("unchecked")
        List<String> missingSources = (List<String>) visReport.get("missing");

        List<Incident> emitted = new ArrayList<>();
        for (List<NormalizedEvent> cluster : clusters) {
            // 4. STAGE progression
            List<String> orderedStages = new ArrayList<>();
            Set<String> mitres = new LinkedHashSet<>();
            for (NormalizedEvent ev : cluster) {
                if (STAGE_RANK.containsKey(ev.getKillChainStage()) && !orderedStages.contains(ev.getKillChainStage())) {
                    orderedStages.add(ev.getKillChainStage());
                }
                if (ev.getMitreTechnique() != null) mitres.add(ev.getMitreTechnique());
            }

            int transitions = 0;
            int prevRank = 0;
            for (String s : orderedStages) {
                int r = STAGE_RANK.getOrDefault(s, 0);
                if (prevRank > 0 && r > prevRank) transitions++;
                prevRank = Math.max(prevRank, r);
            }
            double stageProgression = Math.min(1.0, transitions / 4.0);

            // 5. BLAST RADIUS (BFS shortest hops to Crown Jewel)
            int blastHops = computeCrownJewelBlastHops(cluster);
            double blastFactor = blastHops <= 1 ? 1.0 : (blastHops == 2 ? 0.7 : 0.3);

            // 6. SCORE
            double meanSev = cluster.stream()
                    .mapToDouble(e -> Math.max(e.getRuleScore(), e.getMlAnomalyScore()))
                    .average().orElse(0.0);
            double maxMl = cluster.stream()
                    .mapToDouble(NormalizedEvent::getMlAnomalyScore)
                    .max().orElse(0.0);

            int riskScore = (int) Math.max(0, Math.min(100, Math.round(
                    (meanSev * 30.0 + blastFactor * 25.0 + stageProgression * 30.0 + maxMl * 15.0)
                    * Math.max(0.6, visibilityScore)
            )));

            // 7. EMIT only if multi-stage OR high risk >= 55 (suppresses isolated benign decoy)
            if (riskScore >= 55 || orderedStages.size() >= 2) {
                String primaryEntity = cluster.get(0).getResolvedEntityId();
                String incidentId = "CT-" + String.format("%03d", incidentRepo.count() + 1);
                String severity = riskScore >= 80 ? "CRITICAL" : (riskScore >= 60 ? "HIGH" : (riskScore >= 40 ? "MEDIUM" : "LOW"));
                String mode = orderedStages.size() >= 3 ? "teamwork" : "boost";

                // Attach +/-15m surrounding Context Trail
                Instant minT = cluster.get(0).getTimestamp().minus(Duration.ofMinutes(15));
                Instant maxT = cluster.get(cluster.size() - 1).getTimestamp().plus(Duration.ofMinutes(15));
                Set<String> clusterIds = new HashSet<>();
                cluster.forEach(e -> clusterIds.add(e.getEventId()));
                List<String> contextTrailIds = eventRepo
                        .findByResolvedEntityIdAndTimestampBetweenOrderByTimestampAsc(primaryEntity, minT, maxT)
                        .stream()
                        .map(NormalizedEvent::getEventId)
                        .filter(id -> !clusterIds.contains(id))
                        .limit(20)
                        .toList();

                String title = buildIncidentTitle(orderedStages, primaryEntity);
                Incident inc = Incident.builder()
                        .incidentId(incidentId)
                        .title(title)
                        .primaryEntityId(primaryEntity)
                        .riskScore(riskScore)
                        .severity(severity)
                        .status("OPEN")
                        .stagesJson(toJson(orderedStages))
                        .mitreTechniquesJson(toJson(mitres))
                        .blastRadiusHops(blastHops)
                        .visibilityScore(visibilityScore)
                        .mode(mode)
                        .eventCount(cluster.size())
                        .contextTrailIdsJson(toJson(contextTrailIds))
                        .createdAt(Instant.now())
                        .updatedAt(Instant.now())
                        .build();
                incidentRepo.save(inc);

                for (NormalizedEvent ev : cluster) {
                    ev.setIncidentId(incidentId);
                }
                eventRepo.saveAll(cluster);

                aiClient.investigateAndPersist(inc, cluster, missingSources);
                sseService.broadcastIncident(inc);
                emitted.add(inc);
            }
        }
        return emitted;
    }

    private int computeCrownJewelBlastHops(List<NormalizedEvent> cluster) {
        List<AssetRegistry> allAssets = assetRepo.findAll();
        Map<String, AssetRegistry> byId = new HashMap<>();
        for (AssetRegistry a : allAssets) byId.put(a.getAssetId(), a);

        Queue<String> queue = new ArrayDeque<>();
        Map<String, Integer> dist = new HashMap<>();
        for (NormalizedEvent ev : cluster) {
            String assetId = ev.getTargetAssetId();
            if (byId.containsKey(assetId) && !dist.containsKey(assetId)) {
                dist.put(assetId, 0);
                queue.add(assetId);
            }
        }
        while (!queue.isEmpty()) {
            String cur = queue.poll();
            int d = dist.get(cur);
            AssetRegistry asset = byId.get(cur);
            if (asset != null && asset.isCrownJewel()) return d;
            if (asset != null) {
                for (String adj : parseList(asset.getAdjacentAssetsJson())) {
                    if (!dist.containsKey(adj)) {
                        dist.put(adj, d + 1);
                        queue.add(adj);
                    }
                }
            }
        }
        return 3;
    }

    private String buildIncidentTitle(List<String> stages, String entityId) {
        if (stages.contains("exfiltration")) {
            return "Multi-Stage Account Compromise & Data Exfiltration (" + entityId + ")";
        } else if (stages.contains("lateral_movement")) {
            return "Lateral Movement & Suspicious Execution (" + entityId + ")";
        } else if (stages.contains("privilege_escalation")) {
            return "Account Compromise & Privilege Escalation (" + entityId + ")";
        }
        return "Correlated Multi-System Anomaly (" + entityId + ")";
    }

    private List<String> parseList(String json) {
        try {
            return objectMapper.readValue(json, new TypeReference<>() {});
        } catch (Exception e) {
            return List.of();
        }
    }

    private String toJson(Object obj) {
        try {
            return objectMapper.writeValueAsString(obj);
        } catch (Exception e) {
            return "[]";
        }
    }
}
