package com.example.CAID.repository;

import com.example.CAID.entity.ResponseAction;
import org.springframework.data.jpa.repository.JpaRepository;
import java.util.List;

public interface ResponseActionRepository extends JpaRepository<ResponseAction, String> {
    List<ResponseAction> findByIncidentId(String incidentId);
}
