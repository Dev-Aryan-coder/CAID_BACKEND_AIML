package com.example.CAID.entity;

import jakarta.persistence.*;
import lombok.*;
import java.time.Instant;

@Entity
@Table(name = "pitfall_registry")
@Data
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class PitfallRegistry {
    @Id
    @Column(length = 64)
    private String pitfallId;

    @Column(nullable = false, length = 255)
    private String patternSignature;

    @Column(length = 128)
    private String entityOrIp;

    @Column(nullable = false, columnDefinition = "TEXT")
    private String reason;

    @Column(length = 64)
    private String sourceIncidentId;

    @Column(nullable = false, length = 64)
    private String createdBy;

    @Column(nullable = false)
    private Instant createdAt;
}
