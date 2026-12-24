package com.example.CAID.service.detection;

import com.example.CAID.entity.NormalizedEvent;
import com.example.CAID.repository.NormalizedEventRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.ObjectMapper;

import java.time.Duration;
import java.time.Instant;
import java.util.*;

/**
 * Works out how each event compares with what the same user did before it.
 * Nothing here looks at rule scores, so the ML model stays independent of the rules.
 */
@Service
@RequiredArgsConstructor
public class BehaviourHistory {

    /** A user must have been seen for this long, and this often, before anything counts as "new" for them. */
    private static final Duration SETTLED = Duration.ofHours(24);
    private static final int MIN_EVENTS = 5;
    private static final int MIN_VOLUMES = 20;
    private static final Duration VOLUME_HISTORY = Duration.ofDays(30);

    /** Volume averages are of log(1 + value); null means too little history to compare with. */
    public record Features(int newSourceIp, int newAsset, int failedLogins15m, int hostsLastHour,
                           Double bytesMean, Double bytesStd, Double rowsMean, Double rowsStd) { }

    private record Activity(Instant time, String asset, boolean failedLogin) { }
    private record Volume(Instant time, double bytes, double rows) { }

    private final NormalizedEventRepository eventRepo;
    private final ObjectMapper objectMapper;

    public Map<String, Features> describe(List<NormalizedEvent> batch) {
        if (batch.isEmpty()) return Map.of();
        Set<String> users = new HashSet<>();
        batch.forEach(e -> users.add(e.getResolvedEntityId()));
        Instant first = batch.stream().map(NormalizedEvent::getTimestamp).min(Comparator.naturalOrder()).orElseThrow();
        Instant last = batch.stream().map(NormalizedEvent::getTimestamp).max(Comparator.naturalOrder()).orElseThrow();

        Map<String, Instant> firstSeen = new HashMap<>();
        Map<String, Long> earlierCount = new HashMap<>();
        for (Object[] r : eventRepo.firstSeenByUser(users)) firstSeen.put((String) r[0], (Instant) r[1]);
        for (Object[] r : eventRepo.firstSeenByUserAndIp(users)) firstSeen.put(r[0] + "|ip|" + r[1], (Instant) r[2]);
        for (Object[] r : eventRepo.firstSeenByUserAndAsset(users)) firstSeen.put(r[0] + "|asset|" + r[1], (Instant) r[2]);
        for (Object[] r : eventRepo.countBefore(users, first)) earlierCount.put((String) r[0], (Long) r[1]);

        Map<String, List<Activity>> recent = new HashMap<>();
        for (Object[] r : eventRepo.activityBetween(users, first.minus(Duration.ofHours(1)), last)) {
            recent.computeIfAbsent((String) r[0], k -> new ArrayList<>())
                    .add(new Activity((Instant) r[1], (String) r[2], RuleEngine.isFailedLogin((String) r[3], (String) r[4])));
        }
        Map<String, List<Volume>> volumes = new HashMap<>();
        for (Object[] r : eventRepo.volumesBetween(users, first.minus(VOLUME_HISTORY), last)) {
            volumes.computeIfAbsent((String) r[0], k -> new ArrayList<>()).add(volume((Instant) r[1], (String) r[2]));
        }

        List<NormalizedEvent> ordered = new ArrayList<>(batch);
        ordered.sort(Comparator.comparing(NormalizedEvent::getTimestamp));
        for (NormalizedEvent e : ordered) {
            String user = e.getResolvedEntityId();
            firstSeen.merge(user, e.getTimestamp(), BehaviourHistory::earlier);
            if (e.getSourceIp() != null) firstSeen.merge(user + "|ip|" + e.getSourceIp(), e.getTimestamp(), BehaviourHistory::earlier);
            firstSeen.merge(user + "|asset|" + e.getTargetAssetId(), e.getTimestamp(), BehaviourHistory::earlier);
            recent.computeIfAbsent(user, k -> new ArrayList<>()).add(new Activity(e.getTimestamp(), e.getTargetAssetId(),
                    RuleEngine.isFailedLogin(e.getAction(), e.getOutcome())));
            volumes.computeIfAbsent(user, k -> new ArrayList<>()).add(volume(e.getTimestamp(), e.getMetricsJson()));
        }

        Map<String, Features> out = new HashMap<>();
        for (NormalizedEvent e : ordered) {
            String user = e.getResolvedEntityId();
            Instant now = e.getTimestamp();
            long seen = earlierCount.merge(user, 1L, Long::sum) - 1;
            Instant settledBefore = now.minus(SETTLED);
            boolean known = seen >= MIN_EVENTS && firstSeen.get(user).isBefore(settledBefore);

            Set<String> hosts = new HashSet<>();
            int failures = 0;
            for (Activity a : recent.get(user)) {
                if (a.time().isAfter(now) || a.time().isBefore(now.minus(Duration.ofHours(1)))) continue;
                hosts.add(a.asset());
                if (a.failedLogin() && !a.time().isBefore(now.minus(Duration.ofMinutes(15)))) failures++;
            }
            List<Volume> past = volumes.get(user).stream().filter(v -> v.time().isBefore(settledBefore)).toList();
            double[] bytes = meanAndStd(past.stream().mapToDouble(Volume::bytes).filter(v -> v > 0).toArray());
            double[] rows = meanAndStd(past.stream().mapToDouble(Volume::rows).filter(v -> v > 0).toArray());

            out.put(e.getEventId(), new Features(
                    known && e.getSourceIp() != null && !firstSeen.get(user + "|ip|" + e.getSourceIp()).isBefore(settledBefore) ? 1 : 0,
                    known && !firstSeen.get(user + "|asset|" + e.getTargetAssetId()).isBefore(settledBefore) ? 1 : 0,
                    Math.max(failures, (int) number(metrics(e.getMetricsJson()).get("failed_streak"))), hosts.size(),
                    bytes == null ? null : bytes[0], bytes == null ? null : bytes[1],
                    rows == null ? null : rows[0], rows == null ? null : rows[1]));
        }
        return out;
    }

    private static Instant earlier(Instant a, Instant b) {
        return a.isBefore(b) ? a : b;
    }

    private double[] meanAndStd(double[] values) {
        if (values.length < MIN_VOLUMES) return null;
        double[] logs = Arrays.stream(values).map(Math::log1p).toArray();
        double mean = Arrays.stream(logs).average().orElse(0);
        double variance = Arrays.stream(logs).map(v -> (v - mean) * (v - mean)).average().orElse(0);
        // A floor stops very regular users from looking extreme after a tiny change.
        return new double[]{mean, Math.max(0.5, Math.sqrt(variance))};
    }

    private Volume volume(Instant time, String json) {
        Map<String, Object> m = metrics(json);
        return new Volume(time, number(m.get("bytes_out")), number(m.get("rows_read")));
    }

    private Map<String, Object> metrics(String json) {
        return json == null || json.isBlank() ? Map.of() : objectMapper.readValue(json, new TypeReference<>() { });
    }

    private double number(Object v) {
        return v instanceof Number n ? n.doubleValue() : 0;
    }
}
