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

    private static final Comparator<NormalizedEvent> BY_TIME =
            Comparator.comparing(NormalizedEvent::getTimestamp).thenComparing(NormalizedEvent::getEventId);
    private static final double RULE_THRESHOLD = 0.35;
    private static final double ML_THRESHOLD = 0.65;
    private static final Duration LINK_WINDOW = Duration.ofMinutes(60);
    /** How far around a new batch to look for stored events that may belong to the same attack. */
    private static final Duration HISTORY_RANGE = Duration.ofHours(6);
    /** A single-stage cluster needs a strong rule hit to become an incident; weak signals do not add up to one. */
    private static final double STRONG_RULE_SCORE = 0.70;
    /** Unusual behaviour with no matching rule becomes an incident when it covers several systems.
     *  Chosen on tuning users only; see simulator/compare_detection.py. */
    private static final java.util.regex.Pattern VOLUME_REASON = java.util.regex.Pattern.compile("log1p_\\w+_z=(\\d+\\.?\\d*)");
    private static final double UNUSUAL_SCORE = 0.70;
    private static final int MIN_UNUSUAL_EVENTS = 2;
    private static final int MIN_UNUSUAL_SYSTEMS = 2;
    /** This many strong rule hits in one cluster is a sustained attack, whatever the score. */
    private static final int MIN_STRONG_REPEATS = 5;
    private static final double NEAR_CERTAIN_SCORE = 0.90;
    /** Status of an incident that was absorbed into an older one. Hidden from the dashboard. */
    public static final String MERGED = "MERGED";

    private final NormalizedEventRepository eventRepo;
    private final KnownChangeRepository changeRepo;
    private final AssetRegistryRepository assetRepo;
    private final IncidentRepository incidentRepo;
    private final VisibilityService visibilityService;
    private final AiInvestigationClientService aiClient;
    private final SseService sseService;
    private final ObjectMapper objectMapper;

    /** Synchronized so two batches arriving together cannot open two incidents for one attack. */
    public synchronized List<Incident> correlateBatch(List<NormalizedEvent> events) {
        // 1. SUPPRESS via known_changes
        List<NormalizedEvent> suspicious = new ArrayList<>();
        List<KnownChange> changes = changeRepo.findAll();
        for (NormalizedEvent ev : events) {
            Optional<KnownChange> change = changes.stream()
                    .filter(c -> c.getEntityOrAsset().equals(ev.getResolvedEntityId())
                            && !c.getWindowStart().isAfter(ev.getTimestamp())
                            && !c.getWindowEnd().isBefore(ev.getTimestamp()))
                    .findFirst();
            if (change.isPresent()) {
                ev.setSuppressedByChange(change.get().getChangeId());
                continue;
            }
            // 2. FILTER
            if (ev.getRuleScore() >= RULE_THRESHOLD || ev.getMlAnomalyScore() >= ML_THRESHOLD) {
                suspicious.add(ev);
            }
        }
        eventRepo.saveAll(events);

        if (suspicious.isEmpty()) return List.of();
        suspicious.sort(BY_TIME);

        // 3. LINK new events with each other and with recent stored events, so an attack
        //    that arrives over several batches still becomes one incident.
        Set<String> newIds = new HashSet<>();
        suspicious.forEach(e -> newIds.add(e.getEventId()));
        List<List<NormalizedEvent>> clusters = new ArrayList<>();
        for (List<NormalizedEvent> cluster : buildClusters(withStoredEvents(suspicious))) {
            if (cluster.stream().anyMatch(e -> newIds.contains(e.getEventId()))) clusters.add(cluster);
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

            double evidenceRisk = meanSev * 30.0 + blastFactor * 25.0 + stageProgression * 30.0 + maxMl * 15.0;
            int riskScore = (int) Math.max(0, Math.min(100, Math.round(evidenceRisk * Math.max(0.6, visibilityScore))));

            // 7. EMIT if multi-stage, near-certain evidence, unusual behaviour on several systems,
            //    a strong rule firing again and again,
            //    or high risk backed by a strong rule.
            //    Missing log sources lower the score shown, but must not hide the incident.
            //    An attack that already has an incident updates it instead of opening another.
            double strongest = cluster.stream().mapToDouble(NormalizedEvent::getRuleScore).max().orElse(0.0);
            boolean nearCertain = strongest >= NEAR_CERTAIN_SCORE;
            List<NormalizedEvent> unusual = cluster.stream()
                    .filter(e -> e.getRuleScore() < RULE_THRESHOLD && e.getMlAnomalyScore() >= UNUSUAL_SCORE).toList();
            // Working from a new place looks unusual too, so at least one event must also move unusual amounts of data.
            boolean unusualBehaviour = unusual.size() >= MIN_UNUSUAL_EVENTS
                    && unusual.stream().anyMatch(this::unusualVolume)
                    && unusual.stream().map(NormalizedEvent::getTargetAssetId).distinct().count() >= MIN_UNUSUAL_SYSTEMS;
            // Two different strong techniques are an attack even when both belong to the same stage.
            boolean severalTechniques = cluster.stream().filter(e -> e.getRuleScore() >= STRONG_RULE_SCORE)
                    .map(e -> String.valueOf(e.getMitreTechnique()).split("\\.")[0]).distinct().count() >= 2
                    && cluster.stream().filter(e -> e.getRuleScore() >= STRONG_RULE_SCORE)
                    .anyMatch(e -> !"initial_access".equals(e.getKillChainStage()));
            boolean sustained = cluster.stream().filter(e -> e.getRuleScore() >= STRONG_RULE_SCORE).count() >= MIN_STRONG_REPEATS;
            Incident existing = findAndMergeExisting(cluster);
            if (existing != null || orderedStages.size() >= 2 || nearCertain || unusualBehaviour || sustained || severalTechniques
                    || (Math.round(evidenceRisk) >= 55 && strongest >= STRONG_RULE_SCORE)) {
                String primaryEntity = mainEntity(cluster);
                String incidentId = existing != null
                        ? existing.getIncidentId()
                        : "CT-" + String.format("%03d", incidentRepo.count() + 1);
                // Severity reflects what the evidence shows. The score is lowered when log sources are
                // missing, but that must not make a clear attack look unimportant.
                String severity = evidenceRisk >= 79.5 ? "CRITICAL"
                        : (evidenceRisk >= 59.5 || nearCertain ? "HIGH" : (evidenceRisk >= 39.5 ? "MEDIUM" : "LOW"));
                String mode = orderedStages.size() >= 3 ? "teamwork" : "boost";
                boolean becameCritical = "CRITICAL".equals(severity)
                        && (existing == null || !"CRITICAL".equals(existing.getSeverity()));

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
                        .status(nextStatus(existing, orderedStages))
                        .stagesJson(toJson(orderedStages))
                        .mitreTechniquesJson(toJson(mitres))
                        .blastRadiusHops(blastHops)
                        .visibilityScore(visibilityScore)
                        .mode(mode)
                        .eventCount(cluster.size())
                        .contextTrailIdsJson(toJson(contextTrailIds))
                        .createdAt(existing != null ? existing.getCreatedAt() : Instant.now())
                        .updatedAt(Instant.now())
                        .build();
                incidentRepo.save(inc);

                for (NormalizedEvent ev : cluster) {
                    ev.setIncidentId(incidentId);
                }
                eventRepo.saveAll(cluster);

                // Alert the dashboard straight away, then again once the AI report is ready.
                sseService.broadcastIncident(inc);
                aiClient.investigateAndPersist(inc, cluster, missingSources, becameCritical);
                sseService.broadcastIncident(inc);
                emitted.add(inc);
            }
        }
        return emitted;
    }

    /** Adds stored suspicious events near the new ones, plus every event of any incident they belong to. */
    private List<NormalizedEvent> withStoredEvents(List<NormalizedEvent> fresh) {
        Instant from = fresh.get(0).getTimestamp().minus(HISTORY_RANGE);
        Instant to = fresh.get(fresh.size() - 1).getTimestamp().plus(HISTORY_RANGE);

        Map<String, NormalizedEvent> byId = new LinkedHashMap<>();
        fresh.forEach(e -> byId.put(e.getEventId(), e));
        Set<String> incidentIds = new HashSet<>();
        for (NormalizedEvent e : eventRepo.findSuspiciousBetween(from, to, RULE_THRESHOLD, ML_THRESHOLD)) {
            byId.putIfAbsent(e.getEventId(), e);
            if (e.getIncidentId() != null) incidentIds.add(e.getIncidentId());
        }
        if (!incidentIds.isEmpty()) {
            eventRepo.findByIncidentIdIn(incidentIds).forEach(e -> byId.putIfAbsent(e.getEventId(), e));
        }
        List<NormalizedEvent> all = new ArrayList<>(byId.values());
        all.sort(BY_TIME);
        return all;
    }

    /** Groups time-ordered events that share an entity, IP or host pivot within the link window. */
    private List<List<NormalizedEvent>> buildClusters(List<NormalizedEvent> ordered) {
        List<List<NormalizedEvent>> clusters = new ArrayList<>();
        for (NormalizedEvent ev : ordered) {
            List<NormalizedEvent> home = null;
            for (Iterator<List<NormalizedEvent>> it = clusters.iterator(); it.hasNext(); ) {
                List<NormalizedEvent> cluster = it.next();
                Instant last = cluster.get(cluster.size() - 1).getTimestamp();
                if (Duration.between(last, ev.getTimestamp()).compareTo(LINK_WINDOW) > 0) continue;
                if (cluster.stream().noneMatch(o -> sharesPivot(ev, o))) continue;
                if (home == null) {
                    home = cluster;
                } else {
                    // This event connects two groups that looked separate until now.
                    home.addAll(cluster);
                    it.remove();
                }
            }
            if (home == null) {
                home = new ArrayList<>();
                clusters.add(home);
            }
            home.add(ev);
            home.sort(BY_TIME);
        }
        return clusters;
    }

    /** True when the ML model lists a data volume far above this user's normal among its reasons. */
    private boolean unusualVolume(NormalizedEvent e) {
        var m = VOLUME_REASON.matcher(e.getMlContributorsJson() == null ? "" : e.getMlContributorsJson());
        while (m.find()) if (Double.parseDouble(m.group(1)) >= 3.0) return true;
        return false;
    }

    /** The identity with the most rule evidence against it. */
    private String mainEntity(List<NormalizedEvent> cluster) {
        Map<String, Double> evidence = new LinkedHashMap<>();
        cluster.forEach(e -> evidence.merge(e.getResolvedEntityId(), e.getRuleScore(), Double::sum));
        String best = cluster.get(0).getResolvedEntityId();
        for (Map.Entry<String, Double> e : evidence.entrySet()) {
            if (e.getValue() > evidence.get(best)) best = e.getKey();
        }
        return best;
    }

    private boolean sharesPivot(NormalizedEvent ev, NormalizedEvent other) {
        if (Objects.equals(ev.getResolvedEntityId(), other.getResolvedEntityId())) return true;
        // An unusual event with no matching rule is too weak to join an attack just because it shares
        // a computer or address, or ordinary system traffic would flood the incident.
        if (ev.getRuleScore() < RULE_THRESHOLD || other.getRuleScore() < RULE_THRESHOLD) return false;
        return (ev.getSourceIp() != null && Objects.equals(ev.getSourceIp(), other.getSourceIp()))
                || (ev.getSourceHost() != null && Objects.equals(ev.getSourceHost(), other.getTargetAssetId()));
    }

    /** Returns the oldest incident these events already belong to, folding any others into it. */
    private Incident findAndMergeExisting(List<NormalizedEvent> cluster) {
        Set<String> ids = new HashSet<>();
        cluster.forEach(e -> { if (e.getIncidentId() != null) ids.add(e.getIncidentId()); });
        if (ids.isEmpty()) return null;

        List<Incident> found = new ArrayList<>(incidentRepo.findAllById(ids));
        found.removeIf(i -> MERGED.equals(i.getStatus()));
        if (found.isEmpty()) return null;
        found.sort(Comparator.comparing(Incident::getCreatedAt).thenComparing(Incident::getIncidentId));

        Incident keep = found.get(0);
        for (Incident other : found.subList(1, found.size())) {
            if ("OPEN".equals(other.getStatus())) keep.setStatus("OPEN");
            other.setStatus(MERGED);
            other.setUpdatedAt(Instant.now());
            incidentRepo.save(other);
            aiClient.moveActions(other.getIncidentId(), keep.getIncidentId());
        }
        return keep;
    }

    /** New activity reopens a contained incident; a dismissed one reopens only if the attack reaches a new stage. */
    private String nextStatus(Incident existing, List<String> stages) {
        if (existing == null || "CONTAINED".equals(existing.getStatus())) return "OPEN";
        if ("FALSE_POSITIVE".equals(existing.getStatus())
                && !parseList(existing.getStagesJson()).containsAll(stages)) return "OPEN";
        return existing.getStatus();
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
        if (stages.isEmpty()) return "Unusual Behaviour Across Several Systems (" + entityId + ")";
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
