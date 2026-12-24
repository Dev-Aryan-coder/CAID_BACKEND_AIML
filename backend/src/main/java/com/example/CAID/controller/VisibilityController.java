package com.example.CAID.controller;

import com.example.CAID.repository.*;
import com.example.CAID.service.correlation.CorrelationEngineService;
import com.example.CAID.service.normalization.VisibilityService;
import lombok.RequiredArgsConstructor;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

@RestController
@RequestMapping("/api")
@RequiredArgsConstructor
public class VisibilityController {

    private final VisibilityService visibilityService;
    private final RawLogRepository rawLogRepo;
    private final NormalizedEventRepository eventRepo;
    private final IncidentRepository incidentRepo;
    private final PitfallRegistryRepository pitfallRepo;

    @GetMapping("/visibility")
    public Map<String, Object> getVisibility() {
        return visibilityService.getVisibilityReport();
    }

    @GetMapping("/metrics")
    public Map<String, Object> getMetrics() {
        long rawCount = rawLogRepo.count();
        long triggers = eventRepo.countByRuleScoreGreaterThanEqualOrMlAnomalyScoreGreaterThanEqual(0.35, 0.65);
        long incidents = incidentRepo.countByStatusNot(CorrelationEngineService.MERGED);
        long suppressed = eventRepo.countBySuppressedByChangeIsNotNull();
        long pitfalls = pitfallRepo.count();
        return Map.of(
                "rawEvents", rawCount,
                "triggers", triggers,
                "incidents", incidents,
                "suppressedChanges", suppressed,
                "pitfalls", pitfalls
        );
    }
}
