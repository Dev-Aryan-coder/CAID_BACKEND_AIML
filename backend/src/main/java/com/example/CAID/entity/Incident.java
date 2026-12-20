package com.example.CAID.entity;

import jakarta.persistence.*;
import lombok.*;
import java.time.Instant;

@Entity
@Table(name = "incidents", indexes = {
    @Index(name = "idx_inc_risk", columnList = "riskScore"),
    @Index(name = "idx_inc_status", columnList = "status")
})
@Data
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class Incident {
    @Id
    @Column(length = 64)
    private String incidentId;

    @Column(nullable = false, length = 255)
    private String title;

    @Column(nullable = false, length = 64)
    private String primaryEntityId;

    @Column(nullable = false)
    private int riskScore;

    @Column(nullable = false, length = 16)
    private String severity;

    @Column(nullable = false, length = 32)
    private String status;

    @Column(nullable = false, columnDefinition = "TEXT")
    private String stagesJson;

    @Column(nullable = false, columnDefinition = "TEXT")
    private String mitreTechniquesJson;

    @Column(nullable = false)
    private int blastRadiusHops;

    @Column(nullable = false)
    private double visibilityScore;

    @Column(nullable = false, length = 16)
    private String mode;

    @Column(nullable = false)
    private int eventCount;

    @Column(columnDefinition = "TEXT")
    private String contextTrailIdsJson;

    @Column(nullable = false)
    private Instant createdAt;

    @Column(nullable = false)
    private Instant updatedAt;
}
