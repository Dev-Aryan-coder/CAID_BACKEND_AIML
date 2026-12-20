package com.example.CAID.entity;

import jakarta.persistence.*;
import lombok.*;
import java.time.Instant;

@Entity
@Table(name = "case_files")
@Data
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class CaseFile {
    @Id
    @Column(length = 64)
    private String incidentId;

    @Column(nullable = false, length = 16)
    private String mode;

    @Column(columnDefinition = "LONGTEXT")
    private String routerJson;

    @Column(columnDefinition = "LONGTEXT")
    private String hypothesisJson;

    @Column(columnDefinition = "LONGTEXT")
    private String attckMapJson;

    @Column(columnDefinition = "LONGTEXT")
    private String impactRespJson;

    @Column(columnDefinition = "LONGTEXT")
    private String challengerNotesJson;

    @Column(nullable = false, columnDefinition = "LONGTEXT")
    private String falsifierResultsJson;

    @Column(nullable = false, columnDefinition = "LONGTEXT")
    private String finalReportJson;

    @Column(nullable = false, columnDefinition = "LONGTEXT")
    private String templateFallbackText;

    @Column(nullable = false)
    private boolean usedFallback;

    @Column(nullable = false)
    private Instant updatedAt;
}
