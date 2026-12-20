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
    private final ObjectMapper objectMapper;

    public void applyRulesAndMl(List<NormalizedEvent> events) {
        if (events.isEmpty()) return;

        for (NormalizedEvent ev : events) {
            applyDeterministicRules(ev);
        }
        scoreWithIsolationForest(events);
    }

    private void applyDeterministicRules(NormalizedEvent ev) {
        String act = ev.getAction() != null ? ev.getAction().toLowerCase() : "";
        Map<String, Object> metrics = parseMetrics(ev.getMetricsJson());
        double bytesOut = toDouble(metrics.get("bytes_out"));
        double rowsRead = toDouble(metrics.get("rows_read"));
        int failedStreak = (int) toDouble(metrics.get("failed_streak"));

        if (act.contains("failedlogin") || (failedStreak >= 5 && "failure".equalsIgnoreCase(ev.getOutcome()))) {
            ev.setKillChainStage("initial_access");
            ev.setMitreTechnique("T1110");
            ev.setRuleScore(0.72);
        } else if (act.contains("consoleloginnewip") || act.contains("passwordspray") || act.contains("newcitylogin")) {
            ev.setKillChainStage("initial_access");
            ev.setMitreTechnique("T1078");
            ev.setRuleScore(act.contains("newcity") ? 0.42 : 0.76);
        } else if (act.contains("attachuserpolicy") || act.contains("assumerole") || act.contains("privesc")) {
            ev.setKillChainStage("privilege_escalation");
            ev.setMitreTechnique("T1098");
            ev.setRuleScore(0.86);
        } else if (act.contains("powershell") || act.contains("cmd_") || act.contains("encoded")) {
            ev.setKillChainStage("execution");
            ev.setMitreTechnique("T1059");
            ev.setRuleScore(0.82);
        } else if (act.contains("lateral") || act.contains("winrm") || act.contains("rdp_")) {
            ev.setKillChainStage("lateral_movement");
            ev.setMitreTechnique("T1021");
            ev.setRuleScore(0.79);
        } else if (act.contains("bulkcustomer") || act.contains("exfil") || rowsRead >= 5000 || bytesOut >= 10_000_000) {
            ev.setKillChainStage("exfiltration");
            ev.setMitreTechnique("T1048");
            ev.setRuleScore(0.92);
        } else {
            ev.setKillChainStage("benign");
            ev.setRuleScore(0.05);
        }
    }

    @SuppressWarnings("unchecked")
    private void scoreWithIsolationForest(List<NormalizedEvent> events) {
        try {
            List<Map<String, Object>> payloadEvents = new ArrayList<>();
            for (NormalizedEvent ev : events) {
                Map<String, Object> metrics = parseMetrics(ev.getMetricsJson());
                boolean isExternalIp = ev.getSourceIp() != null && !ev.getSourceIp().startsWith("10.");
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
                item.put("is_new_source_ip_for_entity", isExternalIp ? 1 : 0);
                item.put("is_new_target_asset", ev.getRuleScore() >= 0.4 ? 1 : 0);
                item.put("failed_logins_last_15m", (int) toDouble(metrics.get("failed_streak")));
                item.put("distinct_hosts_touched_1h", ev.getRuleScore() >= 0.7 ? 5 : 1);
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
            log.warn("ML service /ml/score unavailable, using rule fallback: {}", ex.getMessage());
            for (NormalizedEvent ev : events) {
                ev.setMlAnomalyScore(Math.min(0.95, ev.getRuleScore() * 0.9));
                ev.setMlContributorsJson("[\"ml_service_offline_fallback\"]");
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
