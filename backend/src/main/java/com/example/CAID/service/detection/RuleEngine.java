package com.example.CAID.service.detection;

import com.example.CAID.entity.NormalizedEvent;
import com.example.CAID.repository.NormalizedEventRepository;
import org.springframework.core.io.ClassPathResource;
import org.springframework.stereotype.Service;
import tools.jackson.databind.ObjectMapper;

import java.io.IOException;
import java.io.InputStream;
import java.time.Duration;
import java.time.Instant;
import java.util.*;
import java.util.regex.Pattern;
import java.util.stream.Stream;

/** Applies the rules in detection-rules.json, then looks for behaviour that only shows across several events. */
@Service
public class RuleEngine {

    public record Condition(String field, String op, List<String> values) { }
    public record Rule(String id, String name, String format, List<String> eventIds, List<Condition> all,
                       List<Condition> none, String mitre, String tactic, String stage, double score) { }
    public record Behaviour(int windowMinutes, int failedLogins, int spraySourceUsers, int hostHops,
                            int hostHopMinutes, int policyDeletions, int slowGuessHours, int secretReads) { }
    public record RuleFile(String _help, Behaviour behaviour, List<Rule> rules) { }

    private static final Pattern LOGIN = Pattern.compile("(?i)^(user)?log[io]n$|^consolelogin$|session\\.start$|sign-?in$");
    private static final Pattern SECRET_READ = Pattern.compile("^(Batch)?GetSecretValue$");
    private static final Set<String> VOLUME_RULES = Set.of("GEN-09", "GEN-10");
    /** The same large transfer on this many earlier days is routine, such as a nightly backup. */
    private static final int ROUTINE_DAYS = 3;
    private static final Pattern POLICY_DELETE = Pattern.compile("^Delete(User|Role|Group)?Policy$");

    private final NormalizedEventRepository eventRepo;
    private final ObjectMapper mapper;
    private final Behaviour limits;
    private final List<Rule> rules;
    private final Map<String, Pattern> patterns = new HashMap<>();

    public RuleEngine(ObjectMapper mapper, NormalizedEventRepository eventRepo) throws IOException {
        this.eventRepo = eventRepo;
        this.mapper = mapper;
        try (InputStream in = new ClassPathResource("detection-rules.json").getInputStream()) {
            RuleFile file = mapper.readValue(in, RuleFile.class);
            this.limits = file.behaviour();
            this.rules = file.rules();
        }
        // Compiling here means a typing mistake in the file stops startup instead of silently missing attacks.
        for (Rule r : rules) {
            conditions(r).forEach(c -> {
                if (!Set.of("equals", "contains", "endsWith", "regex", "gte").contains(c.op()))
                    throw new IllegalStateException("Rule " + r.id() + " has unknown op " + c.op());
                if (c.op().equals("regex")) c.values().forEach(v ->
                        patterns.computeIfAbsent(v, p -> Pattern.compile(p, Pattern.CASE_INSENSITIVE | Pattern.DOTALL)));
            });
        }
    }

    public void apply(List<NormalizedEvent> events) {
        for (NormalizedEvent ev : events) {
            ev.setKillChainStage("benign");
            ev.setRuleScore(0.05);
            Map<String, String> attrs = ev.getAttributes() != null ? ev.getAttributes() : Map.of();
            rules.stream().filter(r -> matches(r, attrs)).max(Comparator.comparingDouble(Rule::score))
                    .ifPresent(r -> raise(ev, r.id() + " " + r.name(), r.mitre(), r.tactic(), r.stage(), r.score()));
        }
        events.forEach(this::lowerRoutineTransfers);
        applyBehaviour(events);
    }

    private static Stream<Condition> conditions(Rule r) {
        return Stream.concat(r.all().stream(), r.none() == null ? Stream.empty() : r.none().stream());
    }

    private boolean matches(Rule r, Map<String, String> attrs) {
        return r.format().equals(attrs.get("_format"))
                && (r.eventIds() == null || r.eventIds().contains(attrs.getOrDefault("rule_event_id", "")))
                && r.all().stream().allMatch(c -> test(c, attrs))
                && (r.none() == null || r.none().stream().noneMatch(c -> test(c, attrs)));
    }

    private boolean test(Condition c, Map<String, String> attrs) {
        String actual = attrs.get(c.field());
        if (actual == null) return false;
        String lower = actual.toLowerCase(Locale.ROOT);
        return c.values().stream().anyMatch(v -> switch (c.op()) {
            case "equals" -> actual.equalsIgnoreCase(v);
            case "contains" -> lower.contains(v.toLowerCase(Locale.ROOT));
            case "endsWith" -> lower.endsWith(v.toLowerCase(Locale.ROOT));
            case "regex" -> patterns.get(v).matcher(actual).find();
            case "gte" -> number(actual) >= number(v);
            default -> false;
        });
    }

    private double number(String v) {
        try {
            return Double.parseDouble(v);
        } catch (NumberFormatException e) {
            return 0;
        }
    }

    private void raise(NormalizedEvent ev, String rule, String mitre, String tactic, String stage, double score) {
        if (score <= ev.getRuleScore()) return;
        ev.setRuleName(rule);
        ev.setMitreTechnique(mitre);
        ev.setTactic(tactic);
        ev.setKillChainStage(stage);
        ev.setRuleScore(score);
    }

    /** Backups and scheduled reports move a lot of data to the same place again and again. */
    private void lowerRoutineTransfers(NormalizedEvent ev) {
        if (ev.getRuleName() == null || !VOLUME_RULES.contains(ev.getRuleName().split(" ")[0])) return;
        double size = volume(ev.getMetricsJson());
        long days = eventRepo.earlierVolumes(ev.getResolvedEntityId(), ev.getTargetAssetId(),
                        ev.getTimestamp().minus(Duration.ofDays(30)), ev.getTimestamp().minus(Duration.ofHours(12))).stream()
                .filter(row -> volume((String) row[1]) >= size / 3)
                .map(row -> ((Instant) row[0]).atZone(java.time.ZoneOffset.UTC).toLocalDate()).distinct().count();
        if (days < ROUTINE_DAYS) return;
        ev.setRuleName(ev.getRuleName() + ", routine for this user");
        ev.setKillChainStage("benign");
        ev.setMitreTechnique(null);
        ev.setTactic(null);
        ev.setRuleScore(0.10);
    }

    private double volume(String metricsJson) {
        if (metricsJson == null) return 0;
        var metrics = mapper.readTree(metricsJson);
        return Math.max(metrics.path("bytes_out").asDouble(0), metrics.path("rows_read").asDouble(0));
    }

    private void applyBehaviour(List<NormalizedEvent> events) {
        List<NormalizedEvent> fresh = events.stream().filter(this::isCounted).toList();
        if (fresh.isEmpty()) return;

        Instant from = fresh.stream().map(NormalizedEvent::getTimestamp).min(Comparator.naturalOrder()).orElseThrow()
                .minus(Duration.ofHours(limits.slowGuessHours()));
        Instant to = fresh.stream().map(NormalizedEvent::getTimestamp).max(Comparator.naturalOrder()).orElseThrow();
        Map<String, NormalizedEvent> byId = new HashMap<>();
        eventRepo.findLoginsAndPolicyDeletes(from, to).forEach(e -> byId.put(e.getEventId(), e));
        fresh.forEach(e -> byId.put(e.getEventId(), e));
        List<NormalizedEvent> timeline = byId.values().stream().filter(this::isCounted)
                .sorted(Comparator.comparing(NormalizedEvent::getTimestamp)).toList();

        for (NormalizedEvent ev : fresh) {
            List<NormalizedEvent> recent = before(timeline, ev, limits.windowMinutes());
            if (isPolicyDelete(ev)) {
                long deletions = recent.stream().filter(this::isPolicyDelete).filter(e -> sameUser(e, ev)).count();
                if (deletions >= limits.policyDeletions())
                    raise(ev, "BEH-05 " + deletions + " policy deletions in " + limits.windowMinutes() + " minutes",
                            "T1098", "persistence", "privilege_escalation", 0.72);
                continue;
            }
            if (isSecretRead(ev)) {
                long reads = recent.stream().filter(this::isSecretRead).filter(e -> sameUser(e, ev)).count();
                if (reads >= limits.secretReads())
                    raise(ev, "BEH-07 " + reads + " secrets read in " + limits.windowMinutes() + " minutes",
                            "T1555.006", "credential_access", "exfiltration", 0.75);
                continue;
            }
            List<NormalizedEvent> failures = recent.stream().filter(this::isLogin).filter(this::failed).toList();
            long own = failures.stream().filter(e -> sameUser(e, ev)).count();
            long sprayed = ev.getSourceIp() == null ? 0 : failures.stream()
                    .filter(e -> ev.getSourceIp().equals(e.getSourceIp()))
                    .map(NormalizedEvent::getResolvedEntityId).distinct().count();

            if (sprayed >= limits.spraySourceUsers()) {
                raise(ev, "BEH-03 One IP failed to log in as " + sprayed + " users" + (failed(ev) ? "" : ", then got in"),
                        failed(ev) ? "T1110.003" : "T1078", failed(ev) ? "credential_access" : "initial_access",
                        "initial_access", failed(ev) ? 0.80 : 0.88);
            }
            if (own >= limits.failedLogins()) {
                // A person who forgot their password usually signs in from an address they have used before.
                boolean usualPlace = ev.getSourceIp() != null
                        && eventRepo.existsByResolvedEntityIdAndSourceIpAndOutcomeAndTimestampBefore(
                                ev.getResolvedEntityId(), ev.getSourceIp(), "success",
                                ev.getTimestamp().minus(Duration.ofMinutes(limits.windowMinutes())));
                double score = usualPlace ? 0.45 : (failed(ev) ? 0.72 : 0.80);
                raise(ev, (failed(ev) ? "BEH-01 " + own + " failed logins" : "BEH-02 Login worked after " + own + " failures")
                                + (usualPlace ? " from a usual address" : ""),
                        failed(ev) ? "T1110" : "T1078", failed(ev) ? "credential_access" : "initial_access",
                        "initial_access", score);
            }
            if (own < limits.failedLogins() && ev.getSourceIp() != null) {
                // Slow guessing stays under the 15 minute limit but keeps coming from one unfamiliar address.
                long slow = before(timeline, ev, limits.slowGuessHours() * 60).stream()
                        .filter(e -> isLogin(e) && failed(e) && sameUser(e, ev) && ev.getSourceIp().equals(e.getSourceIp())).count();
                if (slow >= limits.failedLogins() && !eventRepo.existsByResolvedEntityIdAndSourceIpAndOutcomeAndTimestampBefore(
                        ev.getResolvedEntityId(), ev.getSourceIp(), "success", ev.getTimestamp().minus(Duration.ofHours(limits.slowGuessHours()))))
                    raise(ev, failed(ev) ? "BEH-06 " + slow + " failed logins spread over hours" : "BEH-06 Login worked after " + slow + " failures spread over hours",
                            failed(ev) ? "T1110" : "T1078", failed(ev) ? "credential_access" : "initial_access",
                            "initial_access", failed(ev) ? 0.55 : 0.78);
            }
            if (!failed(ev) && isRemote(ev)) {
                long hosts = before(timeline, ev, limits.hostHopMinutes()).stream()
                        .filter(e -> isRemote(e) && !failed(e) && sameUser(e, ev))
                        .map(NormalizedEvent::getTargetAssetId).distinct().count();
                if (hosts >= limits.hostHops())
                    raise(ev, "BEH-04 One user reached " + hosts + " computers in an hour",
                            "T1021", "lateral_movement", "lateral_movement", 0.72);
            }
        }
    }

    /** Events up to and including this one, within the given number of minutes. */
    private List<NormalizedEvent> before(List<NormalizedEvent> timeline, NormalizedEvent ev, int minutes) {
        Instant start = ev.getTimestamp().minus(Duration.ofMinutes(minutes));
        return timeline.stream()
                .filter(e -> !e.getTimestamp().isBefore(start) && !e.getTimestamp().isAfter(ev.getTimestamp())).toList();
    }

    static boolean isFailedLogin(String action, String outcome) {
        return LOGIN.matcher(action).find() && "failure".equalsIgnoreCase(outcome);
    }
    private boolean isLogin(NormalizedEvent e) { return LOGIN.matcher(e.getAction()).find(); }
    private boolean isSecretRead(NormalizedEvent e) { return SECRET_READ.matcher(e.getAction()).matches(); }
    private boolean isCounted(NormalizedEvent e) { return isLogin(e) || isPolicyDelete(e) || isSecretRead(e); }
    private boolean isPolicyDelete(NormalizedEvent e) { return POLICY_DELETE.matcher(e.getAction()).matches(); }
    private boolean failed(NormalizedEvent e) { return "failure".equalsIgnoreCase(e.getOutcome()); }
    /** Windows remote logons are the only logins that carry both a source address and the computer reached. */
    private boolean isRemote(NormalizedEvent e) { return "Logon".equals(e.getAction()) && e.getSourceIp() != null; }
    private boolean sameUser(NormalizedEvent a, NormalizedEvent b) {
        return a.getResolvedEntityId().equals(b.getResolvedEntityId());
    }
}
