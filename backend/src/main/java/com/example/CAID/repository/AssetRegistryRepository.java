package com.example.CAID.repository;

import com.example.CAID.entity.*;
import org.springframework.data.jpa.repository.JpaRepository;
import java.util.List;

public interface AssetRegistryRepository extends JpaRepository<AssetRegistry, String> {
    List<AssetRegistry> findByCrownJewelTrue();
}
