package com.example.CAID.entity;

import jakarta.persistence.*;
import lombok.*;
import java.time.Instant;

@Entity
@Table(name = "normalized_events", indexes = {
    @Index(name = "idx_norm_entity_time", columnList = "resolvedEntityId, timestamp"),
    @Index(name = "idx_norm_ip_time", columnList = "sourceIp, timestamp"),
    @Index(name = "idx_norm_incident", columnList = "incidentId"),
    @Index(name = "idx_norm_source_time", columnList = "sourceSystem, timestamp")
})
@Data
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class NormalizedEvent {
    @Id
    @Column(length = 64)
    private String eventId;

    @Column(nullable = false)
    private Instant timestamp;

    @Column(nullable = false, length = 32)
    private String sourceSystem;

    @Column(nullable = false, length = 128)
    private String rawActor;

    @Column(nullable = false, length = 64)
    private String resolvedEntityId;

    @Column(length = 64)
    private String sourceIp;

    @Column(length = 128)
    private String sourceHost;

    @Column(nullable = false, length = 64)
    private String targetAssetId;

    @Column(nullable = false, length = 128)
    private String action;

    @Column(nullable = false, length = 32)
    private String outcome;

    @Column(nullable = false, length = 32)
    private String killChainStage;

    @Column(length = 32)
    private String mitreTechnique;

    @Column(nullable = false)
    private double ruleScore;

    @Column(nullable = false)
    private double mlAnomalyScore;

    @Column(columnDefinition = "TEXT")
    private String mlContributorsJson;

    @Column(columnDefinition = "TEXT")
    private String metricsJson;

    @Column(length = 64)
    private String suppressedByChange;

    @Column(length = 64)
    private String incidentId;

    /** The rule or behaviour that raised this event, in words an analyst can read. */
    @Column(length = 160)
    private String ruleName;

    /** The MITRE ATT&CK tactic. The kill-chain stage above is the coarser group used for scoring. */
    @Column(length = 32)
    private String tactic;

    /** Original log fields, used for rule matching only. Not stored here; raw_logs keeps the full record. */
    @Transient
    @ToString.Exclude
    @EqualsAndHashCode.Exclude
    private java.util.Map<String, String> attributes;
}
