package com.example.CAID.service.ai;

import com.example.CAID.entity.*;
import com.example.CAID.repository.*;
import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.ObjectMapper;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.ParameterizedTypeReference;
import org.springframework.http.MediaType;
import org.springframework.mail.SimpleMailMessage;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.stereotype.Service;
import org.springframework.web.client.RestClient;

import java.time.Instant;
import java.util.*;

@Service
@RequiredArgsConstructor
@Slf4j
public class AiInvestigationClientService {

    private final RestClient mlAiRestClient;
    private final CaseFileRepository caseFileRepo;
    private final ResponseActionRepository actionRepo;
    private final PitfallRegistryRepository pitfallRepo;
    private final ObjectMapper objectMapper;
    private final JavaMailSender mailSender;

    @Value("${spring.mail.username:}")
    private String mailUsername;

    @SuppressWarnings("unchecked")
    public void investigateAndPersist(Incident incident, List<NormalizedEvent> clusterEvents, List<String> missingSources) {
        Map<String, Object> req = buildInvestigatePayload(incident, clusterEvents, missingSources);
        try {
            Map<String, Object> res = mlAiRestClient.post()
                    .uri("/ai/investigate")
                    .contentType(MediaType.APPLICATION_JSON)
                    .body(objectMapper.writeValueAsString(req))
                    .retrieve()
                    .body(new ParameterizedTypeReference<>() {});

            if (res == null) return;

            CaseFile cf = CaseFile.builder()
                    .incidentId(incident.getIncidentId())
                    .mode(str(res.get("mode"), incident.getMode()))
                    .routerJson(toJson(res.get("router_json")))
                    .hypothesisJson(toJson(res.get("hypothesis_json")))
                    .attckMapJson(toJson(res.get("attck_map_json")))
                    .impactRespJson(toJson(res.get("impact_resp_json")))
                    .challengerNotesJson(toJson(res.get("challenger_notes_json")))
                    .falsifierResultsJson(toJson(res.get("falsifier_results_json")))
                    .finalReportJson(toJson(res.get("final_report_json")))
                    .templateFallbackText(str(res.get("template_fallback_text"), ""))
                    .usedFallback(Boolean.TRUE.equals(res.get("used_fallback")))
                    .updatedAt(Instant.now())
                    .build();
            caseFileRepo.save(cf);

            if (actionRepo.findByIncidentId(incident.getIncidentId()).isEmpty()
                    && res.get("recommended_actions") instanceof List<?> recList) {
                List<ResponseAction> toSave = new ArrayList<>();
                for (Object item : recList) {
                    if (item instanceof Map<?, ?> m) {
                        toSave.add(ResponseAction.builder()
                                .actionId("ACT-" + UUID.randomUUID().toString().substring(0, 8))
                                .incidentId(incident.getIncidentId())
                                .actionType(str(m.get("action_type"), "REVOKE_SESSIONS"))
                                .target(str(m.get("target"), incident.getPrimaryEntityId()))
                                .rationale(str(m.get("rationale"), "Recommended containment"))
                                .approvalStatus("PENDING")
                                .build());
                    }
                }
                actionRepo.saveAll(toSave);
            }

            if ("CRITICAL".equalsIgnoreCase(incident.getSeverity())) {
                sendCriticalEmailAlert(incident, cf.getTemplateFallbackText());
            }
        } catch (Exception ex) {
            log.warn("AI service /ai/investigate unavailable: {}", ex.getMessage());
            CaseFile fallback = CaseFile.builder()
                    .incidentId(incident.getIncidentId())
                    .mode(incident.getMode())
                    .falsifierResultsJson("{\"overall_passed\":true,\"checks\":[]}")
                    .finalReportJson("{\"executive_summary\":\"Deterministic fallback active (ML/AI service offline).\"}")
                    .templateFallbackText("Incident " + incident.getIncidentId() + " (" + incident.getSeverity() + ") for " + incident.getPrimaryEntityId())
                    .usedFallback(true)
                    .updatedAt(Instant.now())
                    .build();
            caseFileRepo.save(fallback);
        }
    }

    public Map<String, Object> simulateFalsifierCatch(Incident incident, List<NormalizedEvent> clusterEvents) {
        Map<String, Object> req = buildInvestigatePayload(incident, clusterEvents, List.of());
        String jsonBody;
        try {
            jsonBody = objectMapper.writeValueAsString(req);
        } catch (Exception e) {
            jsonBody = "{}";
        }
        Map<String, Object> res = mlAiRestClient.post()
                .uri("/ai/test-falsifier")
                .contentType(MediaType.APPLICATION_JSON)
                .body(jsonBody)
                .retrieve()
                .body(new ParameterizedTypeReference<>() {});

        if (res != null) {
            caseFileRepo.findById(incident.getIncidentId()).ifPresent(cf -> {
                cf.setFalsifierResultsJson(toJson(res.get("falsifier_audit")));
                cf.setFinalReportJson(toJson(res.get("corrected_report")));
                cf.setUpdatedAt(Instant.now());
                caseFileRepo.save(cf);
            });
        }
        return res != null ? res : Map.of();
    }

    private Map<String, Object> buildInvestigatePayload(Incident incident, List<NormalizedEvent> events, List<String> missingSources) {
        List<Map<String, Object>> evPayload = new ArrayList<>();
        for (NormalizedEvent ev : events) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("event_id", ev.getEventId());
            m.put("timestamp", ev.getTimestamp().toString());
            m.put("source_system", ev.getSourceSystem());
            m.put("raw_actor", ev.getRawActor());
            m.put("resolved_entity_id", ev.getResolvedEntityId());
            m.put("source_ip", ev.getSourceIp());
            m.put("source_host", ev.getSourceHost());
            m.put("target_asset_id", ev.getTargetAssetId());
            m.put("action", ev.getAction());
            m.put("outcome", ev.getOutcome());
            m.put("kill_chain_stage", ev.getKillChainStage());
            m.put("mitre_technique", ev.getMitreTechnique());
            m.put("rule_score", ev.getRuleScore());
            m.put("ml_anomaly_score", ev.getMlAnomalyScore());
            m.put("metrics", parseJsonMap(ev.getMetricsJson()));
            evPayload.add(m);
        }

        List<Map<String, Object>> pitfalls = pitfallRepo.findTop10ByOrderByCreatedAtDesc().stream()
                .map(p -> Map.<String, Object>of(
                        "pitfall_id", p.getPitfallId(),
                        "pattern_signature", p.getPatternSignature(),
                        "entity_or_ip", p.getEntityOrIp() != null ? p.getEntityOrIp() : "",
                        "reason", p.getReason()
                )).toList();

        Map<String, Object> req = new LinkedHashMap<>();
        req.put("incident_id", incident.getIncidentId());
        req.put("title", incident.getTitle());
        req.put("primary_entity_id", incident.getPrimaryEntityId());
        req.put("risk_score", incident.getRiskScore());
        req.put("severity", incident.getSeverity());
        req.put("blast_radius_hops", incident.getBlastRadiusHops());
        req.put("visibility_score", incident.getVisibilityScore());
        req.put("missing_sources", missingSources);
        req.put("stages", parseJsonList(incident.getStagesJson()));
        req.put("events", evPayload);
        req.put("pitfalls", pitfalls);
        return req;
    }

    private void sendCriticalEmailAlert(Incident incident, String summary) {
        if (mailUsername == null || mailUsername.isBlank()) return;
        try {
            SimpleMailMessage msg = new SimpleMailMessage();
            msg.setTo(mailUsername);
            msg.setSubject("[CAID CRITICAL] " + incident.getIncidentId() + " — " + incident.getTitle());
            msg.setText("Risk Score: " + incident.getRiskScore() + "/100\nEntity: " + incident.getPrimaryEntityId() + "\n\n" + summary);
            mailSender.send(msg);
        } catch (Exception e) {
            log.debug("Email alert skipped/failed: {}", e.getMessage());
        }
    }

    private Map<String, Object> parseJsonMap(String json) {
        try {
            return json != null ? objectMapper.readValue(json, new TypeReference<>() {}) : Map.of();
        } catch (Exception e) {
            return Map.of();
        }
    }

    private List<String> parseJsonList(String json) {
        try {
            return json != null ? objectMapper.readValue(json, new TypeReference<>() {}) : List.of();
        } catch (Exception e) {
            return List.of();
        }
    }

    private String toJson(Object obj) {
        try {
            return objectMapper.writeValueAsString(obj != null ? obj : Map.of());
        } catch (Exception e) {
            return "{}";
        }
    }

    private String str(Object v, String fallback) {
        return v != null ? v.toString() : fallback;
    }
}
