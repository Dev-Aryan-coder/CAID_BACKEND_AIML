package com.example.CAID.entity;

import jakarta.persistence.*;
import lombok.*;

@Entity
@Table(name = "asset_registry")
@Data
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class AssetRegistry {
    @Id
    @Column(length = 64)
    private String assetId;

    @Column(nullable = false, length = 128)
    private String hostname;

    @Column(nullable = false, length = 32)
    private String assetType;

    @Column(nullable = false)
    private double criticality;

    @Column(nullable = false)
    private boolean crownJewel;

    @Column(nullable = false, columnDefinition = "TEXT")
    private String adjacentAssetsJson;
}
