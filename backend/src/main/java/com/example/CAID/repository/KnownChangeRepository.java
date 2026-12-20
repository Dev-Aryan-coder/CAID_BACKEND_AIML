package com.example.CAID.repository;

import com.example.CAID.entity.KnownChange;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import java.time.Instant;
import java.util.List;

public interface KnownChangeRepository extends JpaRepository<KnownChange, String> {
    @Query("SELECT k FROM KnownChange k WHERE k.entityOrAsset = :target AND k.windowStart <= :ts AND k.windowEnd >= :ts")
    List<KnownChange> findActiveChanges(@Param("target") String entityOrAsset, @Param("ts") Instant ts);
}
