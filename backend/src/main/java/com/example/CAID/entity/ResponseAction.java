package com.example.CAID.entity;

import jakarta.persistence.*;
import lombok.*;
import java.time.Instant;

@Entity
@Table(name = "response_actions")
@Data
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class ResponseAction {
    @Id
    @Column(length = 64)
    private String actionId;

    @Column(nullable = false, length = 64)
    private String incidentId;

    @Column(nullable = false, length = 64)
    private String actionType;

    @Column(nullable = false, length = 128)
    private String target;

    @Column(nullable = false, length = 255)
    private String rationale;

    @Column(nullable = false, length = 24)
    private String approvalStatus;

    @Column(length = 64)
    private String approvedBy;

    private Instant decidedAt;
}
