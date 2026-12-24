package com.example.CAID.service.correlation;

import com.example.CAID.entity.NormalizedEvent;

import java.util.*;

/** The risk formula, kept with its parts so the dashboard can show how a score adds up. */
public record RiskScore(double severity, int blastHops, int stageMoves, double maxMl, double visibility) {

    static final Map<String, Integer> STAGE_RANK = Map.of(
            "initial_access", 1, "execution", 2, "privilege_escalation", 3, "lateral_movement", 4, "exfiltration", 5);

    /** Events must be in time order. */
    public static RiskScore of(List<NormalizedEvent> events, int blastHops, double visibility) {
        int moves = 0;
        int furthest = 0;
        for (NormalizedEvent e : events) {
            int rank = STAGE_RANK.getOrDefault(e.getKillChainStage(), 0);
            if (furthest > 0 && rank > furthest) moves++;
            furthest = Math.max(furthest, rank);
        }
        return new RiskScore(
                events.stream().mapToDouble(e -> Math.max(e.getRuleScore(), e.getMlAnomalyScore())).average().orElse(0),
                blastHops, moves,
                events.stream().mapToDouble(NormalizedEvent::getMlAnomalyScore).max().orElse(0), visibility);
    }

    private double severityPoints() { return severity * 30; }
    private double blastPoints() { return (blastHops <= 1 ? 1.0 : blastHops == 2 ? 0.7 : 0.3) * 25; }
    private double stagePoints() { return Math.min(1.0, stageMoves / 4.0) * 30; }
    private double mlPoints() { return maxMl * 15; }

    /** What the evidence is worth before missing log sources are taken into account. */
    public double evidence() {
        return severityPoints() + blastPoints() + stagePoints() + mlPoints();
    }

    public int total() {
        return (int) Math.max(0, Math.min(100, Math.round(evidence() * Math.max(0.6, visibility))));
    }

    public Map<String, Object> explain() {
        List<Map<String, Object>> parts = List.of(
                part("How serious the events are", severityPoints(), 30,
                        "Average event strength is " + Math.round(severity * 100) + "%"),
                part("Closeness to critical systems", blastPoints(), 25,
                        blastHops == 0 ? "A critical system was touched directly"
                                : blastHops <= 2 ? blastHops + (blastHops == 1 ? " step" : " steps") + " from a critical system"
                                : "No known critical system within 2 steps"),
                part("How far the attack progressed", stagePoints(), 30,
                        stageMoves + " of 4 possible moves to a later attack stage"),
                part("Unusual behaviour (ML)", mlPoints(), 15,
                        "Most unusual event scored " + Math.round(maxMl * 100) + "%"));
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("parts", parts);
        out.put("subtotal", round(evidence()));
        out.put("visibility", visibility);
        out.put("visibility_cost", round(evidence() * (1 - Math.max(0.6, visibility))));
        out.put("total", total());
        return out;
    }

    private static Map<String, Object> part(String name, double points, int max, String reason) {
        return Map.of("name", name, "points", round(points), "max", max, "reason", reason);
    }

    private static double round(double v) {
        return Math.round(v * 10) / 10.0;
    }
}
