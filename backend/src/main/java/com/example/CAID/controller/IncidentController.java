package com.example.CAID.controller;

import com.example.CAID.dto.ApprovalRequest;
import com.example.CAID.dto.FalsePositiveRequest;
import com.example.CAID.entity.*;
import com.example.CAID.repository.*;
import com.example.CAID.service.ai.AiInvestigationClientService;
import com.example.CAID.service.correlation.CorrelationEngineService;
import com.example.CAID.service.correlation.RiskScore;
import com.example.CAID.service.sse.SseService;
import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.ObjectMapper;
import lombok.RequiredArgsConstructor;
import org.springframework.web.bind.annotation.*;

import java.time.Instant;
import java.util.*;

@RestController
@RequestMapping("/api/incidents")
@RequiredArgsConstructor
public class IncidentController {

    private final IncidentRepository incidentRepo;
    private final NormalizedEventRepository eventRepo;
    private final CaseFileRepository caseFileRepo;
    private final ResponseActionRepository actionRepo;
    private final PitfallRegistryRepository pitfallRepo;
    private final AiInvestigationClientService aiClient;
    private final SseService sseService;
    private final ObjectMapper objectMapper;

    @GetMapping
    public List<Map<String, Object>> listIncidents() {
        List<Map<String, Object>> out = new ArrayList<>();
        for (Incident inc : incidentRepo.findAllByOrderByRiskScoreDescUpdatedAtDesc()) {
            if (CorrelationEngineService.MERGED.equals(inc.getStatus())) continue;
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("incident_id", inc.getIncidentId());
            m.put("title", inc.getTitle());
            m.put("primary_entity_id", inc.getPrimaryEntityId());
            m.put("risk_score", inc.getRiskScore());
            m.put("severity", inc.getSeverity());
            m.put("status", inc.getStatus());
            m.put("blast_radius_hops", inc.getBlastRadiusHops());
            m.put("visibility_score", inc.getVisibilityScore());
            m.put("mode", inc.getMode());
            m.put("event_count", inc.getEventCount());
            m.put("created_at", inc.getCreatedAt());
            out.add(m);
        }
        return out;
    }

    @GetMapping("/{id}")
    public Map<String, Object> getIncidentDetail(@PathVariable String id) {
        Incident inc = incidentRepo.findById(id)
                .orElseThrow(() -> new IllegalArgumentException("Incident not found: " + id));
        List<NormalizedEvent> events = eventRepo.findByIncidentIdOrderByTimestampAsc(id);

        List<String> trailIds = parseList(inc.getContextTrailIdsJson());
        List<NormalizedEvent> trailEvents = trailIds.isEmpty() ? List.of() : eventRepo.findAllById(trailIds);

        CaseFile cf = caseFileRepo.findById(id).orElse(null);
        List<ResponseAction> actions = actionRepo.findByIncidentId(id);

        Map<String, Object> res = new LinkedHashMap<>();
        res.put("incident", toSnakeIncident(inc));
        res.put("score_breakdown", RiskScore.of(events, inc.getBlastRadiusHops(), inc.getVisibilityScore()).explain());
        res.put("events", events.stream().map(this::toSnakeEvent).toList());
        res.put("contextTrailEvents", trailEvents.stream().map(this::toSnakeEvent).toList());
        res.put("caseFile", cf != null ? toSnakeCaseFile(cf) : null);
        res.put("actions", actions.stream().map(this::toSnakeAction).toList());
        return res;
    }

    @PostMapping("/{id}/approve-action")
    public Map<String, Object> approveAction(@PathVariable String id, @RequestBody ApprovalRequest req) {
        // The action must belong to the incident in the address.
        ResponseAction action = Optional.ofNullable(req.getActionId())
                .flatMap(actionRepo::findById)
                .filter(a -> id.equals(a.getIncidentId()))
                .orElseThrow(() -> new IllegalArgumentException("Action not found: " + req.getActionId()));
        action.setApprovalStatus("APPROVED".equalsIgnoreCase(req.getDecision()) ? "APPROVED" : "REJECTED");
        action.setApprovedBy(req.getApprovedBy() != null ? req.getApprovedBy() : "soc-analyst-01");
        action.setDecidedAt(Instant.now());
        actionRepo.save(action);

        List<ResponseAction> all = actionRepo.findByIncidentId(id);
        if (all.stream().anyMatch(a -> "APPROVED".equals(a.getApprovalStatus()))) {
            incidentRepo.findById(id).ifPresent(inc -> {
                inc.setStatus("CONTAINED");
                inc.setUpdatedAt(Instant.now());
                incidentRepo.save(inc);
                sseService.broadcastIncident(inc);
            });
        }
        return toSnakeAction(action);
    }

    @PostMapping("/{id}/mark-false-positive")
    public Map<String, Object> markFalsePositive(@PathVariable String id, @RequestBody FalsePositiveRequest req) {
        Incident inc = incidentRepo.findById(id)
                .orElseThrow(() -> new IllegalArgumentException("Incident not found: " + id));
        inc.setStatus("FALSE_POSITIVE");
        inc.setUpdatedAt(Instant.now());
        incidentRepo.save(inc);

        PitfallRegistry pitfall = PitfallRegistry.builder()
                .pitfallId("PIT-" + UUID.randomUUID().toString().substring(0, 6).toUpperCase())
                .patternSignature("analyst_dismissed_" + inc.getPrimaryEntityId())
                .entityOrIp(inc.getPrimaryEntityId())
                .reason(req.getReason() != null ? req.getReason() : "Marked false positive by analyst")
                .sourceIncidentId(id)
                .createdBy(req.getCreatedBy() != null ? req.getCreatedBy() : "soc-analyst-01")
                .createdAt(Instant.now())
                .build();
        pitfallRepo.save(pitfall);
        sseService.broadcastIncident(inc);

        return Map.of("status", "FALSE_POSITIVE", "pitfall_id", pitfall.getPitfallId());
    }

    @PostMapping("/{id}/simulate-falsifier")
    public Map<String, Object> simulateFalsifier(@PathVariable String id) {
        Incident inc = incidentRepo.findById(id)
                .orElseThrow(() -> new IllegalArgumentException("Incident not found: " + id));
        List<NormalizedEvent> events = eventRepo.findByIncidentIdOrderByTimestampAsc(id);
        return aiClient.simulateFalsifierCatch(inc, events);
    }

    private Map<String, Object> toSnakeIncident(Incident inc) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("incident_id", inc.getIncidentId());
        m.put("title", inc.getTitle());
        m.put("primary_entity_id", inc.getPrimaryEntityId());
        m.put("risk_score", inc.getRiskScore());
        m.put("severity", inc.getSeverity());
        m.put("status", inc.getStatus());
        m.put("blast_radius_hops", inc.getBlastRadiusHops());
        m.put("visibility_score", inc.getVisibilityScore());
        m.put("mode", inc.getMode());
        m.put("event_count", inc.getEventCount());
        m.put("created_at", inc.getCreatedAt());
        return m;
    }

    private Map<String, Object> toSnakeEvent(NormalizedEvent e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("event_id", e.getEventId());
        m.put("timestamp", e.getTimestamp().toString());
        m.put("source_system", e.getSourceSystem());
        m.put("raw_actor", e.getRawActor());
        m.put("resolved_entity_id", e.getResolvedEntityId());
        m.put("source_ip", e.getSourceIp());
        m.put("source_host", e.getSourceHost());
        m.put("target_asset_id", e.getTargetAssetId());
        m.put("action", e.getAction());
        m.put("outcome", e.getOutcome());
        m.put("kill_chain_stage", e.getKillChainStage());
        m.put("mitre_technique", e.getMitreTechnique());
        m.put("rule_name", e.getRuleName());
        m.put("tactic", e.getTactic());
        m.put("rule_score", e.getRuleScore());
        m.put("ml_anomaly_score", e.getMlAnomalyScore());
        m.put("ml_contributors", parseList(e.getMlContributorsJson()));
        return m;
    }

    private Map<String, Object> toSnakeCaseFile(CaseFile cf) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("incident_id", cf.getIncidentId());
        m.put("mode", cf.getMode());
        m.put("used_fallback", cf.isUsedFallback());
        Map<String, Object> router = parseMap(cf.getRouterJson());
        m.put("answer_source", router.get("answer_source"));
        m.put("models_used", router.get("models_used"));
        m.put("template_fallback_text", cf.getTemplateFallbackText());
        m.put("hypothesis_json", parseMap(cf.getHypothesisJson()));
        m.put("challenger_notes_json", parseMap(cf.getChallengerNotesJson()));
        m.put("falsifier_results_json", parseMap(cf.getFalsifierResultsJson()));
        m.put("final_report_json", parseMap(cf.getFinalReportJson()));
        return m;
    }

    private Map<String, Object> toSnakeAction(ResponseAction a) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("action_id", a.getActionId());
        m.put("incident_id", a.getIncidentId());
        m.put("action_type", a.getActionType());
        m.put("target", a.getTarget());
        m.put("rationale", a.getRationale());
        m.put("approval_status", a.getApprovalStatus());
        m.put("approved_by", a.getApprovedBy());
        return m;
    }

    private Map<String, Object> parseMap(String json) {
        try {
            return json != null ? objectMapper.readValue(json, new TypeReference<>() {}) : Map.of();
        } catch (Exception e) {
            return Map.of();
        }
    }

    private List<String> parseList(String json) {
        try {
            return json != null ? objectMapper.readValue(json, new TypeReference<>() {}) : List.of();
        } catch (Exception e) {
            return List.of();
        }
    }
}
