package com.example.CAID.repository;

import com.example.CAID.entity.*;
import org.springframework.data.jpa.repository.JpaRepository;
import java.time.Instant;
import java.util.List;
import java.util.Optional;

public interface RawLogRepository extends JpaRepository<RawLog, Long> {
    boolean existsByEventId(String eventId);
}
