package com.example.CAID.repository;

import com.example.CAID.entity.PitfallRegistry;
import org.springframework.data.jpa.repository.JpaRepository;
import java.util.List;

public interface PitfallRegistryRepository extends JpaRepository<PitfallRegistry, String> {
    List<PitfallRegistry> findTop10ByOrderByCreatedAtDesc();
}
