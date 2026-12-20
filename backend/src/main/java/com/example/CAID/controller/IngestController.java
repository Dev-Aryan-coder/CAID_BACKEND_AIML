package com.example.CAID.controller;

import com.example.CAID.dto.IngestBatchRequest;
import com.example.CAID.entity.Incident;
import com.example.CAID.entity.NormalizedEvent;
import com.example.CAID.entity.RawLog;
import com.example.CAID.repository.RawLogRepository;
import com.example.CAID.service.correlation.CorrelationEngineService;
import com.example.CAID.service.detection.RuleAndMlDetectionService;
import com.example.CAID.service.normalization.EcsNormalizationService;
import lombok.RequiredArgsConstructor;
import org.springframework.web.bind.annotation.*;

import java.util.*;

@RestController
@RequestMapping("/api/ingest")
@RequiredArgsConstructor
public class IngestController {

    private final RawLogRepository rawLogRepo;
    private final EcsNormalizationService normalizer;
    private final RuleAndMlDetectionService detector;
    private final CorrelationEngineService correlator;

    @PostMapping("/batch")
    public Map<String, Object> ingestBatch(@RequestBody IngestBatchRequest req) {
        List<Map<String, Object>> logs = req.getLogs() != null ? req.getLogs() : List.of();
        List<RawLog> rawToSave = new ArrayList<>();
        List<NormalizedEvent> normalized = new ArrayList<>();

        for (Map<String, Object> raw : logs) {
            RawLog r = normalizer.toRawLog(raw);
            if (!rawLogRepo.existsByEventId(r.getEventId())) {
                rawToSave.add(r);
                normalized.add(normalizer.normalize(raw));
            }
        }
        rawLogRepo.saveAll(rawToSave);
        detector.applyRulesAndMl(normalized);
        List<Incident> incidents = correlator.correlateBatch(normalized);

        return Map.of(
                "ingested", rawToSave.size(),
                "incidentsEmitted", incidents.size(),
                "incidentIds", incidents.stream().map(Incident::getIncidentId).toList()
        );
    }
}
