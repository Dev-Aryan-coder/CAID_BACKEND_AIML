package com.example.CAID.entity;

import jakarta.persistence.*;
import lombok.*;
import java.time.Instant;

@Entity
@Table(name = "raw_logs", indexes = {
    @Index(name = "idx_raw_source_time", columnList = "sourceSystem, ingestedAt")
})
@Data
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class RawLog {
    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(nullable = false, unique = true, length = 64)
    private String eventId;

    @Column(nullable = false, length = 32)
    private String sourceSystem;

    @Column(nullable = false)
    private Instant ingestedAt;

    @Column(nullable = false, columnDefinition = "LONGTEXT")
    private String rawPayload;
}
