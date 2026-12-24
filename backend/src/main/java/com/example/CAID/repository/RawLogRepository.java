package com.example.CAID.repository;

import com.example.CAID.entity.*;
import org.springframework.data.jpa.repository.JpaRepository;
import java.time.Instant;
import java.util.List;
import java.util.Optional;

public interface RawLogRepository extends JpaRepository<RawLog, Long> {
    boolean existsByEventId(String eventId);
    long countByEventIdStartingWith(String prefix);

    @org.springframework.data.jpa.repository.Query("SELECT r.eventId FROM RawLog r WHERE r.eventId IN :ids")
    java.util.Set<String> findStoredIds(@org.springframework.data.repository.query.Param("ids") java.util.Collection<String> ids);
}
