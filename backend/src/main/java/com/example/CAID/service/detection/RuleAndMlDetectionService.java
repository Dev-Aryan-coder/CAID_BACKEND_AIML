package com.example.CAID.service.detection;

import com.example.CAID.entity.NormalizedEvent;
import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.ObjectMapper;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.core.ParameterizedTypeReference;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Service;
import org.springframework.web.client.RestClient;

import java.util.*;

@Service
@RequiredArgsConstructor
@Slf4j
public class RuleAndMlDetectionService {

    private final RestClient mlAiRestClient;
    private final RuleEngine ruleEngine;
    private final BehaviourHistory behaviourHistory;
    private final ObjectMapper objectMapper;

    public void applyRulesAndMl(List<NormalizedEvent> events) {
        if (events.isEmpty()) return;

        ruleEngine.apply(events);
        scoreWithIsolationForest(events);
    }

    @SuppressWarnings("unchecked")
    private void scoreWithIsolationForest(List<NormalizedEvent> events) {
        try {
            Map<String, BehaviourHistory.Features> history = behaviourHistory.describe(events);
            List<Map<String, Object>> payloadEvents = new ArrayList<>();
            for (NormalizedEvent ev : events) {
                Map<String, Object> metrics = parseMetrics(ev.getMetricsJson());
                BehaviourHistory.Features past = history.get(ev.getEventId());
                Map<String, Object> item = new LinkedHashMap<>();
                item.put("event_id", ev.getEventId());
                item.put("timestamp", ev.getTimestamp().toString());
                item.put("source_system", ev.getSourceSystem());
                item.put("raw_actor", ev.getRawActor());
                item.put("resolved_entity_id", ev.getResolvedEntityId());
                item.put("source_ip", ev.getSourceIp());
                item.put("source_host", ev.getSourceHost());
                item.put("target_asset_id", ev.getTargetAssetId());
                item.put("action", ev.getAction());
                item.put("outcome", ev.getOutcome());
                item.put("kill_chain_stage", ev.getKillChainStage());
                item.put("mitre_technique", ev.getMitreTechnique());
                item.put("rule_score", ev.getRuleScore());
                item.put("ml_anomaly_score", 0.0);
                item.put("metrics", metrics);
                item.put("is_new_source_ip_for_entity", past.newSourceIp());
                item.put("is_new_target_asset", past.newAsset());
                item.put("failed_logins_last_15m", past.failedLogins15m());
                item.put("distinct_hosts_touched_1h", past.hostsLastHour());
                item.put("bytes_mean", past.bytesMean());
                item.put("bytes_std", past.bytesStd());
                item.put("rows_mean", past.rowsMean());
                item.put("rows_std", past.rowsStd());
                payloadEvents.add(item);
            }

            Map<String, Object> res = mlAiRestClient.post()
                    .uri("/ml/score")
                    .contentType(MediaType.APPLICATION_JSON)
                    .body(objectMapper.writeValueAsString(Map.of("events", payloadEvents)))
                    .retrieve()
                    .body(new ParameterizedTypeReference<>() {});

            if (res != null && res.get("scores") instanceof List<?> scoresList) {
                Map<String, Map<String, Object>> byId = new HashMap<>();
                for (Object obj : scoresList) {
                    if (obj instanceof Map<?, ?> m) {
                        Object id = m.get("event_id");
                        if (id != null) byId.put(id.toString(), (Map<String, Object>) m);
                    }
                }
                for (NormalizedEvent ev : events) {
                    Map<String, Object> s = byId.get(ev.getEventId());
                    if (s != null) {
                        ev.setMlAnomalyScore(toDouble(s.get("ml_anomaly_score")));
                        ev.setMlContributorsJson(objectMapper.writeValueAsString(s.get("top_contributors")));
                    }
                }
            }
        } catch (Exception ex) {
            log.warn("ML service /ml/score unavailable, using rules only: {}", ex.getMessage());
            for (NormalizedEvent ev : events) {
                ev.setMlAnomalyScore(0.0);
                ev.setMlContributorsJson("[\"ml_service_offline\"]");
            }
        }
    }

    private Map<String, Object> parseMetrics(String json) {
        if (json == null || json.isBlank()) return Map.of();
        try {
            return objectMapper.readValue(json, new TypeReference<>() {});
        } catch (Exception e) {
            return Map.of();
        }
    }

    private double toDouble(Object v) {
        if (v instanceof Number n) return n.doubleValue();
        try {
            return v != null ? Double.parseDouble(v.toString()) : 0.0;
        } catch (Exception e) {
            return 0.0;
        }
    }
}
