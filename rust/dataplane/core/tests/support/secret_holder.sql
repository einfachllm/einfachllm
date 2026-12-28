INSERT INTO organizations (id, name, allow_non_eu, spend) VALUES ('acme', 'Acme', FALSE, 0.0);
INSERT INTO teams (id, org_id, name, spend) VALUES ('eng', 'acme', 'Engineering', 0.0);
INSERT INTO users (id, org_id, type, role) VALUES ('alice', 'acme', 'human', 'member');
INSERT INTO api_keys (id, team_id, user_id, hashed_key, prefix, name, allowed_models, allowed_mcp_servers,
    allowed_mcp_tools, allowed_a2a_agents, spend, allow_non_eu, audit_content, ip_allowlist, revoked, created_at)
SELECT id, 'eng', 'alice', id, 'p', id, '[]', '[]', '[]', '[]', 0.0, FALSE, FALSE, '[]', FALSE, '2026-01-01 00:00:00'
FROM (SELECT 'by-self' AS id UNION ALL SELECT 'by-lead' UNION ALL SELECT 'by-master' UNION ALL SELECT 'unaudited') k;
INSERT INTO audit_logs (actor, action, target, ts) VALUES
    ('user:alice', 'key.mint', 'by-self', '2026-01-01 00:00:00'),
    ('user:lead', 'key.mint', 'by-lead', '2026-01-01 00:00:00'),
    ('master', 'key.mint', 'by-master', '2026-01-01 00:00:00'),
    ('user:alice', 'key.revoke', 'unaudited', '2026-01-01 00:00:00');
