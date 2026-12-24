-- CAID (Cyber AI Defence) — MySQL 8.0 Schema (PS-01 Blueprint Section 9.1)
CREATE DATABASE IF NOT EXISTS CAID_db
  CHARACTER SET utf8mb4
  COLLATE utf8mb4_unicode_ci;

USE CAID_db;

-- 1. Immutable forensic evidence store
CREATE TABLE IF NOT EXISTS raw_logs (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    event_id VARCHAR(64) NOT NULL UNIQUE,
    source_system VARCHAR(32) NOT NULL,
    ingested_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    raw_payload JSON NOT NULL,
    INDEX idx_raw_source_time (source_system, ingested_at)
) ENGINE=InnoDB;

-- 2. ECS-aligned normalized events
CREATE TABLE IF NOT EXISTS normalized_events (
    event_id VARCHAR(64) PRIMARY KEY,
    timestamp DATETIME(3) NOT NULL,
    source_system VARCHAR(32) NOT NULL,
    raw_actor VARCHAR(128) NOT NULL,
    resolved_entity_id VARCHAR(64) NOT NULL,
    source_ip VARCHAR(64) NULL,
    source_host VARCHAR(128) NULL,
    target_asset_id VARCHAR(64) NOT NULL,
    action VARCHAR(128) NOT NULL,
    outcome VARCHAR(32) NOT NULL,
    kill_chain_stage VARCHAR(32) NOT NULL,
    mitre_technique VARCHAR(32) NULL,
    rule_score DOUBLE NOT NULL DEFAULT 0.0,
    ml_anomaly_score DOUBLE NOT NULL DEFAULT 0.0,
    ml_contributors_json JSON NULL,
    metrics_json JSON NULL,
    suppressed_by_change VARCHAR(64) NULL,
    incident_id VARCHAR(64) NULL,
    rule_name VARCHAR(160) NULL,
    tactic VARCHAR(32) NULL,
    INDEX idx_norm_entity_time (resolved_entity_id, timestamp),
    INDEX idx_norm_ip_time (source_ip, timestamp),
    INDEX idx_norm_incident (incident_id),
    INDEX idx_norm_source_time (source_system, timestamp)
) ENGINE=InnoDB;

-- 3. Entity resolution alias mapping
CREATE TABLE IF NOT EXISTS entity_aliases (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    raw_actor VARCHAR(128) NOT NULL,
    source_system VARCHAR(32) NOT NULL,
    resolved_entity_id VARCHAR(64) NOT NULL,
    display_name VARCHAR(128) NOT NULL,
    role VARCHAR(64) NOT NULL,
    department VARCHAR(64) NULL,
    UNIQUE KEY uk_actor_source (raw_actor, source_system),
    INDEX idx_resolved_entity (resolved_entity_id)
) ENGINE=InnoDB;

-- 4. Enterprise asset registry (for Crown Jewel Blast Radius)
CREATE TABLE IF NOT EXISTS asset_registry (
    asset_id VARCHAR(64) PRIMARY KEY,
    hostname VARCHAR(128) NOT NULL,
    asset_type VARCHAR(32) NOT NULL,
    criticality DOUBLE NOT NULL DEFAULT 0.5,
    is_crown_jewel BOOLEAN NOT NULL DEFAULT FALSE,
    adjacent_assets_json JSON NOT NULL
) ENGINE=InnoDB;

-- 5. Authorized maintenance & CI/CD deploy windows (Change-Context Suppression)
CREATE TABLE IF NOT EXISTS known_changes (
    change_id VARCHAR(64) PRIMARY KEY,
    entity_or_asset VARCHAR(128) NOT NULL,
    window_start DATETIME(3) NOT NULL,
    window_end DATETIME(3) NOT NULL,
    change_type VARCHAR(64) NOT NULL,
    approved_by VARCHAR(128) NOT NULL,
    notes VARCHAR(255) NULL,
    INDEX idx_change_entity_window (entity_or_asset, window_start, window_end)
) ENGINE=InnoDB;

-- 6. Correlated security incidents
CREATE TABLE IF NOT EXISTS incidents (
    incident_id VARCHAR(64) PRIMARY KEY,
    title VARCHAR(255) NOT NULL,
    primary_entity_id VARCHAR(64) NOT NULL,
    risk_score INT NOT NULL,
    severity VARCHAR(16) NOT NULL,
    status VARCHAR(32) NOT NULL DEFAULT 'OPEN',
    stages_json JSON NOT NULL,
    mitre_techniques_json JSON NOT NULL,
    blast_radius_hops INT NOT NULL DEFAULT 99,
    visibility_score DOUBLE NOT NULL DEFAULT 1.0,
    mode VARCHAR(16) NOT NULL DEFAULT 'boost',
    event_count INT NOT NULL DEFAULT 0,
    context_trail_ids_json JSON NULL,
    graph_json JSON NULL,
    created_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    updated_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3),
    INDEX idx_inc_risk (risk_score DESC),
    INDEX idx_inc_status (status)
) ENGINE=InnoDB;

-- 7. Antigravity-style Shared Case File + Falsifier audit trail
CREATE TABLE IF NOT EXISTS case_files (
    incident_id VARCHAR(64) PRIMARY KEY,
    mode VARCHAR(16) NOT NULL,
    router_json JSON NULL,
    hypothesis_json JSON NULL,
    attck_map_json JSON NULL,
    impact_resp_json JSON NULL,
    challenger_notes_json JSON NULL,
    falsifier_results_json JSON NOT NULL,
    final_report_json JSON NOT NULL,
    template_fallback_text TEXT NOT NULL,
    used_fallback BOOLEAN NOT NULL DEFAULT FALSE,
    updated_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3),
    CONSTRAINT fk_case_incident FOREIGN KEY (incident_id) REFERENCES incidents(incident_id) ON DELETE CASCADE
) ENGINE=InnoDB;

-- 8. Pitfall Registry (Cross-incident analyst feedback & falsifier memory)
CREATE TABLE IF NOT EXISTS pitfall_registry (
    pitfall_id VARCHAR(64) PRIMARY KEY,
    pattern_signature VARCHAR(255) NOT NULL,
    entity_or_ip VARCHAR(128) NULL,
    reason TEXT NOT NULL,
    source_incident_id VARCHAR(64) NULL,
    created_by VARCHAR(64) NOT NULL,
    created_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3)
) ENGINE=InnoDB;

-- 9. Human-in-the-loop containment actions
CREATE TABLE IF NOT EXISTS response_actions (
    action_id VARCHAR(64) PRIMARY KEY,
    incident_id VARCHAR(64) NOT NULL,
    action_type VARCHAR(64) NOT NULL,
    target VARCHAR(128) NOT NULL,
    rationale VARCHAR(255) NOT NULL,
    approval_status VARCHAR(24) NOT NULL DEFAULT 'PENDING',
    approved_by VARCHAR(64) NULL,
    decided_at DATETIME(3) NULL,
    CONSTRAINT fk_resp_incident FOREIGN KEY (incident_id) REFERENCES incidents(incident_id) ON DELETE CASCADE
) ENGINE=InnoDB;
