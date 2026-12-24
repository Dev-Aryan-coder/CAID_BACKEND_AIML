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
    private final LogFormatAdapter formatAdapter;
    private final ObjectMapper objectMapper;

    public RawLog toRawLog(Map<String, Object> raw, Map<String, Object> adapted) {
        String eventId = str(adapted.get("event_id"), "EVT-" + UUID.randomUUID().toString().substring(0, 8));
        String source = str(adapted.get("source_system"), "unknown");
        String json;
        try {
            json = objectMapper.writeValueAsString(raw);
        } catch (Exception e) {
            json = "{}";
        }
        return RawLog.builder()
                .eventId(LogFormatAdapter.fit(eventId, 64))
                .sourceSystem(source)
                .ingestedAt(Instant.now())
                .rawPayload(json)
                .build();
    }

    /** Pass the record through {@link LogFormatAdapter} first. */
    public NormalizedEvent normalize(Map<String, Object> raw, Map<String, String> aliases) {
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

        String resolvedEntity = resolveEntity(rawActor, source, aliases);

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
                .eventId(LogFormatAdapter.fit(eventId, 64))
                .timestamp(ts)
                .sourceSystem(source)
                .rawActor(LogFormatAdapter.fit(rawActor, 128))
                .resolvedEntityId(LogFormatAdapter.fit(resolvedEntity, 64))
                .sourceIp(LogFormatAdapter.fit(ip, 64))
                .sourceHost(LogFormatAdapter.fit(sourceHost, 128))
                .targetAssetId(LogFormatAdapter.fit(asset, 64))
                .action(LogFormatAdapter.fit(action, 128))
                .outcome(outcome)
                .killChainStage("benign")
                .ruleScore(0.0)
                .mlAnomalyScore(0.0)
                .metricsJson(metricsJson)
                .attributes(ruleAttributes(raw, action, outcome, metrics))
                .build();
    }

    private Map<String, String> ruleAttributes(Map<String, Object> raw, String action, String outcome, Map<String, Object> metrics) {
        Map<String, String> attrs = formatAdapter.attributes(raw);
        attrs.put("action", action);
        attrs.put("outcome", outcome);
        metrics.forEach((k, v) -> attrs.put(k, v.toString()));
        return attrs;
    }

    /** All known aliases, loaded once per batch instead of once per event. */
    public Map<String, String> loadAliases() {
        Map<String, String> aliases = new HashMap<>();
        for (EntityAlias a : aliasRepo.findAll()) {
            aliases.put(a.getSourceSystem() + "|" + a.getRawActor().toLowerCase(Locale.ROOT), a.getResolvedEntityId());
            aliases.putIfAbsent("|" + a.getRawActor().toLowerCase(Locale.ROOT), a.getResolvedEntityId());
        }
        return aliases;
    }

    private String resolveEntity(String rawActor, String source, Map<String, String> aliases) {
        String actor = rawActor.toLowerCase(Locale.ROOT);
        String any = aliases.getOrDefault("|" + actor, rawActor);
        return aliases.getOrDefault(source + "|" + actor, any);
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
