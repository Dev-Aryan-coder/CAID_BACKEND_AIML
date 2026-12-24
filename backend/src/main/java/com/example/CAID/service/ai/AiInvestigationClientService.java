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
    public void investigateAndPersist(Incident incident, List<NormalizedEvent> clusterEvents,
                                      List<String> missingSources, boolean becameCritical) {
        Map<String, Object> req = buildInvestigatePayload(incident, clusterEvents, missingSources);
        try {
            Map<String, Object> res = mlAiRestClient.post()
                    .uri("/ai/investigate")
                    .contentType(MediaType.APPLICATION_JSON)
                    .body(objectMapper.writeValueAsString(req))
                    .retrieve()
                    .body(new ParameterizedTypeReference<>() {});

            if (res == null) throw new IllegalStateException("empty response");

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

            if (res.get("recommended_actions") instanceof List<?> recList) {
                for (Object item : recList) {
                    if (item instanceof Map<?, ?> m) {
                        addActionIfNew(incident.getIncidentId(),
                                str(m.get("action_type"), "REVOKE_SESSIONS"),
                                str(m.get("target"), incident.getPrimaryEntityId()),
                                str(m.get("rationale"), "Recommended containment"));
                    }
                }
            }

            if (becameCritical) {
                sendCriticalEmailAlert(incident, cf.getTemplateFallbackText());
            }
        } catch (Exception ex) {
            log.warn("AI service /ai/investigate unavailable: {}", ex.getMessage());
            String summary = offlineSummary(incident, clusterEvents);
            CaseFile fallback = CaseFile.builder()
                    .incidentId(incident.getIncidentId())
                    .mode(incident.getMode())
                    .routerJson("{\"answer_source\":\"offline\"}")
                    .falsifierResultsJson("{\"status\":\"NOT_RUN\",\"overall_passed\":false,\"checks\":[]}")
                    .finalReportJson(toJson(Map.of("executive_summary", summary)))
                    .templateFallbackText(summary)
                    .usedFallback(true)
                    .updatedAt(Instant.now())
                    .build();
            caseFileRepo.save(fallback);
            addOfflineActions(incident, clusterEvents);
            if (becameCritical) sendCriticalEmailAlert(incident, summary);
        }
    }

    /** Moves containment actions when one incident is folded into another, keeping analyst decisions. */
    public void moveActions(String fromIncidentId, String toIncidentId) {
        List<ResponseAction> kept = new ArrayList<>(actionRepo.findByIncidentId(toIncidentId));
        for (ResponseAction a : actionRepo.findByIncidentId(fromIncidentId)) {
            boolean duplicate = kept.stream().anyMatch(k ->
                    k.getActionType().equals(a.getActionType()) && k.getTarget().equals(a.getTarget()));
            if (duplicate && "PENDING".equals(a.getApprovalStatus())) continue;
            a.setIncidentId(toIncidentId);
            kept.add(actionRepo.save(a));
        }
    }

    private void addActionIfNew(String incidentId, String type, String target, String rationale) {
        boolean known = actionRepo.findByIncidentId(incidentId).stream()
                .anyMatch(a -> a.getActionType().equals(type) && a.getTarget().equals(target));
        if (known) return;
        actionRepo.save(ResponseAction.builder()
                .actionId("ACT-" + UUID.randomUUID().toString().substring(0, 8))
                .incidentId(incidentId)
                .actionType(type)
                .target(target)
                .rationale(rationale)
                .approvalStatus("PENDING")
                .build());
    }

    /** Same playbook as the Python service, so containment advice still appears when that service is down. */
    private void addOfflineActions(Incident incident, List<NormalizedEvent> events) {
        String id = incident.getIncidentId();
        for (NormalizedEvent ev : events) {
            switch (ev.getKillChainStage()) {
                case "initial_access" -> addActionIfNew(id, "REVOKE_SESSIONS", ev.getResolvedEntityId(),
                        "Invalidate active SSO/OAuth tokens and enforce MFA step-up");
                case "execution" -> addActionIfNew(id, "ISOLATE_HOST", ev.getTargetAssetId(),
                        "Quarantine endpoint host from internal lateral network");
                case "privilege_escalation" -> addActionIfNew(id, "DISABLE_IAM_ROLE", ev.getResolvedEntityId(),
                        "Detach elevated IAM policy / suspend privileged account");
                case "lateral_movement" -> addActionIfNew(id, "BLOCK_INTERNAL_PIVOT", ev.getTargetAssetId(),
                        "Restrict East-West RDP/SSH/WinRM access from source host");
                case "exfiltration" -> addActionIfNew(id, "BLOCK_EGRESS_IP",
                        ev.getSourceIp() != null ? ev.getSourceIp() : ev.getTargetAssetId(),
                        "Block suspicious external IP at perimeter firewall & lock DB export");
                default -> { }
            }
        }
    }

    private String offlineSummary(Incident incident, List<NormalizedEvent> events) {
        StringBuilder sb = new StringBuilder("AI service offline. Rule-based summary: ")
                .append(events.size()).append(" linked events for ").append(incident.getPrimaryEntityId())
                .append(", risk ").append(incident.getRiskScore()).append("/100. Timeline: ");
        for (int i = 0; i < events.size(); i++) {
            NormalizedEvent ev = events.get(i);
            if (i > 0) sb.append(" | ");
            sb.append(ev.getTimestamp()).append(' ').append(ev.getAction())
                    .append(" on ").append(ev.getTargetAssetId()).append(" [").append(ev.getEventId()).append(']');
        }
        return sb.toString();
    }

    /** Runs the falsifiers on a deliberately false claim. Nothing is saved, so the real report is untouched. */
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

        // Only notes about the people and addresses in this incident. Notes about others mislead the AI.
        Set<String> involved = new LinkedHashSet<>();
        if (incident.getPrimaryEntityId() != null) involved.add(incident.getPrimaryEntityId());
        for (NormalizedEvent ev : events) {
            if (ev.getResolvedEntityId() != null) involved.add(ev.getResolvedEntityId());
            if (ev.getSourceIp() != null) involved.add(ev.getSourceIp());
        }
        List<Map<String, Object>> pitfalls = pitfallRepo.findRecentAbout(involved).stream()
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
