package com.example.CAID.repository;

import com.example.CAID.entity.Incident;
import org.springframework.data.jpa.repository.JpaRepository;
import java.util.List;

public interface IncidentRepository extends JpaRepository<Incident, String> {
    List<Incident> findAllByOrderByRiskScoreDescUpdatedAtDesc();
    List<Incident> findByPrimaryEntityIdAndStatusOrderByUpdatedAtDesc(String primaryEntityId, String status);
    long countByStatusNot(String status);
}
