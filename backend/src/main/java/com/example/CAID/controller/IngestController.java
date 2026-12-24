package com.example.CAID.controller;

import com.example.CAID.dto.IngestBatchRequest;
import com.example.CAID.entity.Incident;
import com.example.CAID.entity.NormalizedEvent;
import com.example.CAID.entity.RawLog;
import com.example.CAID.repository.RawLogRepository;
import com.example.CAID.service.correlation.CorrelationEngineService;
import com.example.CAID.service.detection.RuleAndMlDetectionService;
import com.example.CAID.service.normalization.EcsNormalizationService;
import com.example.CAID.service.normalization.LogFormatAdapter;
import lombok.RequiredArgsConstructor;
import org.springframework.web.bind.annotation.*;

import java.util.*;

@RestController
@RequestMapping("/api/ingest")
@RequiredArgsConstructor
public class IngestController {

    private final RawLogRepository rawLogRepo;
    private final EcsNormalizationService normalizer;
    private final LogFormatAdapter formatAdapter;
    private final RuleAndMlDetectionService detector;
    private final CorrelationEngineService correlator;

    @PostMapping("/batch")
    public Map<String, Object> ingestBatch(@RequestBody IngestBatchRequest req) {
        return ingest(req.getLogs() != null ? req.getLogs() : List.of(), true);
    }

    Map<String, Object> ingest(List<Map<String, Object>> logs, boolean investigate) {
        List<RawLog> rawToSave = new ArrayList<>();
        List<NormalizedEvent> normalized = new ArrayList<>();

        Map<String, Map<String, Object>> adaptedById = new LinkedHashMap<>();
        Map<String, RawLog> rawById = new LinkedHashMap<>();
        for (Map<String, Object> raw : logs) {
            Map<String, Object> adapted = formatAdapter.adapt(raw);
            RawLog r = normalizer.toRawLog(raw, adapted);
            if (rawById.putIfAbsent(r.getEventId(), r) == null) adaptedById.put(r.getEventId(), adapted);
        }
        Set<String> stored = rawById.isEmpty() ? Set.of() : rawLogRepo.findStoredIds(rawById.keySet());
        Map<String, String> aliases = normalizer.loadAliases();
        rawById.forEach((id, r) -> {
            if (stored.contains(id)) return;
            rawToSave.add(r);
            normalized.add(normalizer.normalize(adaptedById.get(id), aliases));
        });
        rawLogRepo.saveAll(rawToSave);
        detector.applyRulesAndMl(normalized);
        List<Incident> incidents = correlator.correlateBatch(normalized, investigate);

        return Map.of(
                "ingested", rawToSave.size(),
                "incidentsEmitted", incidents.size(),
                "incidentIds", incidents.stream().map(Incident::getIncidentId).toList()
        );
    }
}
