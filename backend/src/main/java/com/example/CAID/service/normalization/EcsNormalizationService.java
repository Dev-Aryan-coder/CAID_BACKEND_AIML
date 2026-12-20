package com.example.CAID.service.normalization;

import com.example.CAID.entity.EntityAlias;
import com.example.CAID.entity.NormalizedEvent;
import com.example.CAID.entity.RawLog;
import com.example.CAID.repository.EntityAliasRepository;
import tools.jackson.databind.ObjectMapper;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.*;

@Service
@RequiredArgsConstructor
public class EcsNormalizationService {

    private final EntityAliasRepository aliasRepo;
    private final VisibilityService visibilityService;
    private final ObjectMapper objectMapper;

    public RawLog toRawLog(Map<String, Object> raw) {
        String eventId = str(raw.get("event_id"), "EVT-" + UUID.randomUUID().toString().substring(0, 8));
        String source = str(raw.get("source_system"), "unknown");
        String json;
        try {
            json = objectMapper.writeValueAsString(raw);
        } catch (Exception e) {
            json = "{}";
        }
        return RawLog.builder()
                .eventId(eventId)
                .sourceSystem(source)
                .ingestedAt(Instant.now())
                .rawPayload(json)
                .build();
    }

    public NormalizedEvent normalize(Map<String, Object> raw) {
        String eventId = str(raw.get("event_id"), "EVT-" + UUID.randomUUID().toString().substring(0, 8));
        String source = str(raw.get("source_system"), "identity");
        visibilityService.recordHeartbeat(source);

        Instant ts;
        try {
            ts = Instant.parse(str(raw.get("timestamp"), Instant.now().toString()));
        } catch (Exception e) {
            ts = Instant.now();
        }

        String rawActor = firstNonBlank(raw, "username", "principal", "user", "db_user", "src_user", "raw_actor");
        if (rawActor == null) rawActor = "unknown";

        String ip = firstNonBlank(raw, "ip_address", "source_ip", "client_ip", "src_ip");
        String sourceHost = firstNonBlank(raw, "source_host");
        String asset = firstNonBlank(raw, "target", "resource", "host", "database", "dst_asset", "target_asset_id");
        if (asset == null) asset = "AST-UNKNOWN";

        String action = firstNonBlank(raw, "event_name", "process_name", "query_type", "protocol", "action");
        if (action == null) action = "UnknownAction";

        String outcome = str(raw.get("outcome"), "success");

        String resolvedEntity = resolveEntity(rawActor, source);

        Map<String, Object> metrics = new LinkedHashMap<>();
        metrics.put("bytes_out", num(raw.get("bytes_out")));
        metrics.put("rows_read", num(raw.get("rows_read")));
        metrics.put("failed_streak", (int) num(raw.get("failed_streak")));
        String metricsJson;
        try {
            metricsJson = objectMapper.writeValueAsString(metrics);
        } catch (Exception e) {
            metricsJson = "{}";
        }

        return NormalizedEvent.builder()
                .eventId(eventId)
                .timestamp(ts)
                .sourceSystem(source)
                .rawActor(rawActor)
                .resolvedEntityId(resolvedEntity)
                .sourceIp(ip)
                .sourceHost(sourceHost)
                .targetAssetId(asset)
                .action(action)
                .outcome(outcome)
                .killChainStage("benign")
                .ruleScore(0.0)
                .mlAnomalyScore(0.0)
                .metricsJson(metricsJson)
                .build();
    }

    private String resolveEntity(String rawActor, String source) {
        Optional<EntityAlias> exact = aliasRepo.findByRawActorAndSourceSystem(rawActor, source);
        if (exact.isPresent()) return exact.get().getResolvedEntityId();
        return aliasRepo.findFirstByRawActor(rawActor)
                .map(EntityAlias::getResolvedEntityId)
                .orElse(rawActor);
    }

    private String firstNonBlank(Map<String, Object> map, String... keys) {
        for (String k : keys) {
            Object v = map.get(k);
            if (v != null && !v.toString().isBlank()) return v.toString();
        }
        return null;
    }

    private String str(Object v, String fallback) {
        return (v != null && !v.toString().isBlank()) ? v.toString() : fallback;
    }

    private double num(Object v) {
        if (v instanceof Number n) return n.doubleValue();
        try {
            return v != null ? Double.parseDouble(v.toString()) : 0.0;
        } catch (Exception e) {
            return 0.0;
        }
    }
}
