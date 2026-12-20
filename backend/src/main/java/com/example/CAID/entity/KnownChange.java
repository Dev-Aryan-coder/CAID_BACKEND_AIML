package com.example.CAID.entity;

import jakarta.persistence.*;
import lombok.*;
import java.time.Instant;

@Entity
@Table(name = "known_changes", indexes = {
    @Index(name = "idx_change_entity_window", columnList = "entityOrAsset, windowStart, windowEnd")
})
@Data
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class KnownChange {
    @Id
    @Column(length = 64)
    private String changeId;

    @Column(nullable = false, length = 128)
    private String entityOrAsset;

    @Column(nullable = false)
    private Instant windowStart;

    @Column(nullable = false)
    private Instant windowEnd;

    @Column(nullable = false, length = 64)
    private String changeType;

    @Column(nullable = false, length = 128)
    private String approvedBy;

    @Column(length = 255)
    private String notes;
}
