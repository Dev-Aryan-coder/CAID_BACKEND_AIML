-- CAID (Cyber AI Defence) — Enterprise Seed Data (Entities, Crown Jewel Assets, Known Changes, Pitfalls)
USE CAID_db;

-- Entity Aliases (resolves heterogeneous identities across 5 systems)
INSERT INTO entity_aliases (raw_actor, source_system, resolved_entity_id, display_name, role, department) VALUES
('john.doe', 'identity', 'ENT-EMP-042', 'John Doe', 'Cloud Platform Engineer', 'Engineering'),
('john@company.com', 'identity', 'ENT-EMP-042', 'John Doe', 'Cloud Platform Engineer', 'Engineering'),
('john-admin', 'cloud_iam', 'ENT-EMP-042', 'John Doe', 'Cloud Platform Engineer', 'Engineering'),
('CORP\\jdoe', 'endpoint', 'ENT-EMP-042', 'John Doe', 'Cloud Platform Engineer', 'Engineering'),
('db_svc_jdoe', 'database', 'ENT-EMP-042', 'John Doe', 'Cloud Platform Engineer', 'Engineering'),

('sarah.chen', 'identity', 'ENT-EMP-019', 'Sarah Chen', 'Principal SRE', 'Infrastructure'),
('sarah@company.com', 'identity', 'ENT-EMP-019', 'Sarah Chen', 'Principal SRE', 'Infrastructure'),
('sarah-sre', 'cloud_iam', 'ENT-EMP-019', 'Sarah Chen', 'Principal SRE', 'Infrastructure'),

('svc-ci-deploy', 'cloud_iam', 'ENT-SVC-007', 'CI/CD Deploy Bot', 'Service Account', 'DevOps'),
('ci_runner', 'endpoint', 'ENT-SVC-007', 'CI/CD Deploy Bot', 'Service Account', 'DevOps'),
('db_migrator', 'database', 'ENT-SVC-007', 'CI/CD Deploy Bot', 'Service Account', 'DevOps'),

('alex.rivera', 'identity', 'ENT-EMP-088', 'Alex Rivera', 'Finance Analyst', 'Finance'),
('alex@company.com', 'identity', 'ENT-EMP-088', 'Alex Rivera', 'Finance Analyst', 'Finance')
ON DUPLICATE KEY UPDATE display_name = VALUES(display_name);

-- Asset Registry (with Crown Jewel flags & adjacency graph for Blast Radius)
INSERT INTO asset_registry (asset_id, hostname, asset_type, criticality, is_crown_jewel, adjacent_assets_json) VALUES
('AST-IDP-OKTA', 'idp.company.com', 'identity_provider', 0.90, FALSE, '["AST-AWS-PROD-IAM", "AST-VPN-GW-01", "AST-WKSTN-042"]'),
('AST-VPN-GW-01', 'vpn-gw-01.company.com', 'network_gateway', 0.70, FALSE, '["AST-SRV-APP-02", "AST-SRV-DEV-01", "AST-IDP-OKTA"]'),
('AST-WKSTN-042', 'wkstn-jdoe-042.corp', 'endpoint', 0.50, FALSE, '["AST-SRV-DEV-01", "AST-SRV-APP-02", "AST-AWS-PROD-IAM"]'),
('AST-SRV-DEV-01', 'srv-dev-01.internal', 'server', 0.40, FALSE, '["AST-WKSTN-042", "AST-VPN-GW-01"]'),
('AST-AWS-PROD-IAM', 'aws-prod-iam', 'cloud_iam', 0.95, TRUE, '["AST-SRV-APP-02", "AST-DB-CUST-01", "AST-S3-FINANCE"]'),
('AST-SRV-APP-02', 'srv-app-02.internal', 'server', 0.80, FALSE, '["AST-DB-CUST-01", "AST-AWS-PROD-IAM", "AST-NET-EGRESS"]'),
('AST-DB-CUST-01', 'db-cust-prod-01.internal', 'database', 1.00, TRUE, '["AST-SRV-APP-02", "AST-NET-EGRESS"]'),
('AST-S3-FINANCE', 's3-finance-vault', 'cloud_storage', 1.00, TRUE, '["AST-AWS-PROD-IAM", "AST-NET-EGRESS"]'),
('AST-NET-EGRESS', 'fw-egress-01.edge', 'network_edge', 0.85, FALSE, '["AST-SRV-APP-02", "AST-DB-CUST-01"]')
ON DUPLICATE KEY UPDATE criticality = VALUES(criticality), adjacent_assets_json = VALUES(adjacent_assets_json);

-- Authorized Maintenance / Deploy Window (proves Change-Context Suppression)
INSERT INTO known_changes (change_id, entity_or_asset, window_start, window_end, change_type, approved_by, notes) VALUES
('CHG-2026-881', 'ENT-SVC-007', '2026-12-20 08:00:00', '2026-12-20 12:00:00', 'CI/CD Schema Migration', 'cab-release-bot', 'Approved Sunday morning production schema migration')
ON DUPLICATE KEY UPDATE notes = VALUES(notes);

-- Seed Pitfall Registry
INSERT INTO pitfall_registry (pitfall_id, pattern_signature, entity_or_ip, reason, source_incident_id, created_by) VALUES
('PIT-001', 'new_city_login_no_escalation', 'ENT-EMP-019', 'Sarah Chen (Principal SRE) travels weekly between BLR and HYD; isolated new-city login without privilege change is benign.', NULL, 'soc-lead')
ON DUPLICATE KEY UPDATE reason = VALUES(reason);
