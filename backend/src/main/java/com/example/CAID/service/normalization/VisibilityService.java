package com.example.CAID.service.normalization;

import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;

@Service
public class VisibilityService {
    private static final List<String> ALL_SOURCES = List.of("identity", "cloud_iam", "endpoint", "database", "network");
    private final Map<String, Instant> lastSeen = new ConcurrentHashMap<>();

    public void recordHeartbeat(String sourceSystem) {
        if (sourceSystem != null && !sourceSystem.isBlank()) {
            lastSeen.put(sourceSystem, Instant.now());
        }
    }

    public Map<String, Object> getVisibilityReport() {
        Map<String, Boolean> sources = new LinkedHashMap<>();
        List<String> missing = new ArrayList<>();
        int active = 0;
        for (String src : ALL_SOURCES) {
            boolean online = lastSeen.containsKey(src);
            sources.put(src, online);
            if (online) {
                active++;
            } else {
                missing.add(src);
            }
        }
        double score = lastSeen.isEmpty() ? 1.0 : Math.max(0.6, (double) active / ALL_SOURCES.size());
        Map<String, Object> report = new LinkedHashMap<>();
        report.put("score", score);
        report.put("sources", sources);
        report.put("missing", lastSeen.isEmpty() ? List.of() : missing);
        return report;
    }
}
