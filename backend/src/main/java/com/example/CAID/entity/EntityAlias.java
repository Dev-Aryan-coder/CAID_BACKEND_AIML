package com.example.CAID.entity;

import jakarta.persistence.*;
import lombok.*;

@Entity
@Table(name = "entity_aliases", uniqueConstraints = {
    @UniqueConstraint(name = "uk_actor_source", columnNames = {"rawActor", "sourceSystem"})
}, indexes = {
    @Index(name = "idx_resolved_entity", columnList = "resolvedEntityId")
})
@Data
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class EntityAlias {
    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(nullable = false, length = 128)
    private String rawActor;

    @Column(nullable = false, length = 32)
    private String sourceSystem;

    @Column(nullable = false, length = 64)
    private String resolvedEntityId;

    @Column(nullable = false, length = 128)
    private String displayName;

    @Column(nullable = false, length = 64)
    private String role;

    @Column(length = 64)
    private String department;
}
