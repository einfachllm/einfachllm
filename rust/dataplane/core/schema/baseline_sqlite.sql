CREATE TABLE a2a_tasks (
	agent_id VARCHAR NOT NULL, 
	task_id VARCHAR NOT NULL, 
	api_key_id VARCHAR NOT NULL, 
	team_id VARCHAR NOT NULL, 
	org_id VARCHAR, 
	context_id VARCHAR, 
	created_at DATETIME NOT NULL, 
	PRIMARY KEY (agent_id, task_id)
);

CREATE TABLE admin_credentials (
	user_id VARCHAR NOT NULL, 
	password_hash VARCHAR, 
	totp_secret VARCHAR, 
	totp_confirmed BOOLEAN NOT NULL, 
	totp_last_counter INTEGER NOT NULL, 
	updated_at DATETIME NOT NULL, 
	PRIMARY KEY (user_id), 
	FOREIGN KEY(user_id) REFERENCES users (id)
);

CREATE TABLE alert_states (
	id INTEGER NOT NULL, 
	scope VARCHAR NOT NULL, 
	scope_id VARCHAR NOT NULL, 
	threshold_pct INTEGER NOT NULL, 
	period VARCHAR NOT NULL, 
	limit_value FLOAT NOT NULL, 
	spend_at_fire FLOAT NOT NULL, 
	fired_at DATETIME NOT NULL, 
	PRIMARY KEY (id), 
	CONSTRAINT uq_alert_state UNIQUE (scope, scope_id, threshold_pct, period)
);

CREATE TABLE "api_keys" (
	id VARCHAR NOT NULL, 
	team_id VARCHAR NOT NULL, 
	user_id VARCHAR NOT NULL, 
	hashed_key VARCHAR NOT NULL, 
	prefix VARCHAR NOT NULL, 
	name VARCHAR NOT NULL, 
	allowed_models JSON NOT NULL, 
	budget_limit FLOAT, 
	spend FLOAT NOT NULL, 
	rate_limit INTEGER, 
	allow_non_eu BOOLEAN NOT NULL, 
	expires_at DATETIME, 
	revoked BOOLEAN NOT NULL, 
	tpm_limit INTEGER, 
	created_at DATETIME, 
	ip_allowlist JSON DEFAULT '[]' NOT NULL, 
	allowed_mcp_servers JSON DEFAULT '[]' NOT NULL, 
	audit_content BOOLEAN DEFAULT (false) NOT NULL, 
	risk_class VARCHAR, 
	use_case VARCHAR, 
	mcp_rate_limit INTEGER, 
	allowed_mcp_tools JSON DEFAULT '[]' NOT NULL, 
	allowed_a2a_agents JSON DEFAULT '[]' NOT NULL, 
	a2a_rate_limit INTEGER, 
	limit_policy VARCHAR, 
	lineage_id VARCHAR, 
	PRIMARY KEY (id)
);

CREATE TABLE audit_logs (
	id INTEGER NOT NULL, 
	actor VARCHAR NOT NULL, 
	action VARCHAR NOT NULL, 
	target VARCHAR NOT NULL, 
	ts DATETIME NOT NULL, team_id VARCHAR, prev_hash VARCHAR, row_hash VARCHAR, request_id VARCHAR, 
	PRIMARY KEY (id)
);

CREATE TABLE deleted_entities (
	id INTEGER NOT NULL, 
	kind VARCHAR NOT NULL, 
	entity_id VARCHAR NOT NULL, 
	name VARCHAR NOT NULL, 
	team_id VARCHAR, 
	org_id VARCHAR, 
	user_id VARCHAR, 
	prefix VARCHAR, 
	spend FLOAT NOT NULL, 
	deleted_by VARCHAR NOT NULL, 
	deleted_at DATETIME NOT NULL, lineage_id VARCHAR, 
	PRIMARY KEY (id)
);

CREATE TABLE inference_audit (
	id INTEGER NOT NULL, 
	api_key_id VARCHAR NOT NULL, 
	team_id VARCHAR, 
	org_id VARCHAR, 
	risk_class VARCHAR, 
	use_case VARCHAR, 
	model VARCHAR NOT NULL, 
	upstream_model VARCHAR, 
	protocol VARCHAR, 
	prompt TEXT, 
	response TEXT, 
	finish_reason VARCHAR, 
	tokens_in INTEGER DEFAULT 0 NOT NULL, 
	tokens_out INTEGER DEFAULT 0 NOT NULL, 
	ts DATETIME NOT NULL, request_id VARCHAR, 
	PRIMARY KEY (id)
);

CREATE TABLE master_credential (
	id INTEGER NOT NULL, 
	totp_secret VARCHAR, 
	totp_confirmed BOOLEAN NOT NULL, 
	totp_last_counter INTEGER NOT NULL, 
	updated_at DATETIME NOT NULL, 
	PRIMARY KEY (id)
);

CREATE TABLE mcp_oauth_tokens (
	server_id VARCHAR NOT NULL, 
	access_token VARCHAR NOT NULL, 
	refresh_token VARCHAR, 
	expires_at DATETIME, 
	updated_at DATETIME NOT NULL, 
	PRIMARY KEY (server_id)
);

CREATE TABLE operator_tokens (
	id VARCHAR NOT NULL, 
	name VARCHAR NOT NULL, 
	hashed_token VARCHAR NOT NULL, 
	prefix VARCHAR NOT NULL, 
	permissions JSON NOT NULL, 
	expires_at DATETIME NOT NULL, 
	revoked BOOLEAN NOT NULL, 
	created_at DATETIME NOT NULL, 
	revoked_at DATETIME, 
	PRIMARY KEY (id)
);

CREATE TABLE organizations (
	id VARCHAR NOT NULL, 
	name VARCHAR NOT NULL, 
	allow_non_eu BOOLEAN NOT NULL, 
	budget_limit FLOAT, 
	spend FLOAT NOT NULL, 
	PRIMARY KEY (id)
);

CREATE TABLE rollup_watermarks (
	name VARCHAR NOT NULL, 
	watermark VARCHAR NOT NULL, 
	PRIMARY KEY (name)
);

CREATE TABLE schema_version (
	version VARCHAR(32) NOT NULL, 
	CONSTRAINT schema_version_pkc PRIMARY KEY (version)
);

CREATE TABLE team_membership (
	team_id VARCHAR NOT NULL, 
	user_id VARCHAR NOT NULL, role VARCHAR, 
	PRIMARY KEY (team_id, user_id), 
	FOREIGN KEY(team_id) REFERENCES teams (id), 
	FOREIGN KEY(user_id) REFERENCES users (id)
);

CREATE TABLE "teams" (
	id VARCHAR NOT NULL, 
	org_id VARCHAR NOT NULL, 
	name VARCHAR NOT NULL, 
	budget_limit FLOAT, 
	spend FLOAT NOT NULL, 
	use_case VARCHAR, 
	risk_class VARCHAR, 
	annex_iii BOOLEAN DEFAULT (false) NOT NULL, 
	owner VARCHAR, 
	contact VARCHAR, 
	audit_content BOOLEAN DEFAULT (false) NOT NULL, 
	allowed_models JSON DEFAULT '[]' NOT NULL, 
	limit_policy VARCHAR, 
	guardrail_policy VARCHAR, 
	member_budget FLOAT, 
	member_budget_period VARCHAR, 
	rpm_limit INTEGER, 
	tpm_limit INTEGER, 
	mcp_rpm_limit INTEGER, member_limit_policy VARCHAR, 
	PRIMARY KEY (id), 
	FOREIGN KEY(org_id) REFERENCES organizations (id)
);

CREATE TABLE tool_call_logs (
	id INTEGER NOT NULL, 
	api_key_id VARCHAR NOT NULL, 
	team_id VARCHAR, 
	org_id VARCHAR, 
	model VARCHAR NOT NULL, 
	provider_id VARCHAR, 
	agent VARCHAR, 
	session_id VARCHAR, 
	tool_name VARCHAR NOT NULL, 
	count INTEGER NOT NULL, 
	ts DATETIME NOT NULL, 
	PRIMARY KEY (id), 
	FOREIGN KEY(api_key_id) REFERENCES api_keys (id)
);

CREATE TABLE usage_logs (
	id INTEGER NOT NULL, 
	api_key_id VARCHAR NOT NULL, 
	model VARCHAR NOT NULL, 
	tokens_in INTEGER NOT NULL, 
	tokens_out INTEGER NOT NULL, 
	cost FLOAT NOT NULL, 
	latency_ms INTEGER NOT NULL, 
	end_user VARCHAR, 
	ts DATETIME NOT NULL, team_id VARCHAR, org_id VARCHAR, provider_id VARCHAR, upstream_model VARCHAR, protocol VARCHAR, stream BOOLEAN DEFAULT 0 NOT NULL, finish_reason VARCHAR, tool_call_count INTEGER DEFAULT 0 NOT NULL, agent VARCHAR, session_id VARCHAR, cached_tokens INTEGER DEFAULT 0 NOT NULL, ttft_ms INTEGER, provider_type VARCHAR, reference_cost FLOAT, user_id VARCHAR, risk_class VARCHAR, use_case VARCHAR, status VARCHAR DEFAULT 'success' NOT NULL, shadow BOOLEAN DEFAULT 0 NOT NULL, status_code INTEGER, request_id VARCHAR, cache_write_tokens INTEGER DEFAULT 0 NOT NULL, reasoning_tokens INTEGER DEFAULT 0 NOT NULL, 
	PRIMARY KEY (id), 
	FOREIGN KEY(api_key_id) REFERENCES api_keys (id)
);

CREATE TABLE usage_rollup_hourly (
	id INTEGER NOT NULL, 
	bucket VARCHAR NOT NULL, 
	team_id VARCHAR NOT NULL, 
	model VARCHAR NOT NULL, 
	provider_id VARCHAR NOT NULL, 
	status VARCHAR NOT NULL, 
	requests INTEGER NOT NULL, 
	tokens_in INTEGER NOT NULL, 
	tokens_out INTEGER NOT NULL, 
	cost FLOAT NOT NULL, 
	tool_calls INTEGER NOT NULL, 
	latency_ms_sum FLOAT NOT NULL, 
	ttft_ms_sum FLOAT NOT NULL, 
	ttft_count INTEGER NOT NULL, 
	local_savings FLOAT NOT NULL, 
	tokens_local INTEGER NOT NULL, 
	tokens_cloud INTEGER NOT NULL, cached_tokens INTEGER DEFAULT 0 NOT NULL, cache_write_tokens INTEGER DEFAULT 0 NOT NULL, reasoning_tokens INTEGER DEFAULT 0 NOT NULL, 
	PRIMARY KEY (id), 
	CONSTRAINT uq_usage_rollup_hourly UNIQUE (bucket, team_id, model, provider_id, status)
);

CREATE TABLE users (
	id VARCHAR NOT NULL, 
	org_id VARCHAR NOT NULL, 
	type VARCHAR NOT NULL, 
	role VARCHAR NOT NULL, 
	email VARCHAR, source VARCHAR, disabled BOOLEAN DEFAULT 0 NOT NULL, external_id VARCHAR, 
	PRIMARY KEY (id), 
	FOREIGN KEY(org_id) REFERENCES organizations (id)
);

CREATE TABLE webauthn_credentials (
	credential_id VARCHAR NOT NULL, 
	user_id VARCHAR NOT NULL, 
	public_key VARCHAR NOT NULL, 
	sign_count INTEGER NOT NULL, 
	label VARCHAR NOT NULL, 
	created_at DATETIME NOT NULL, 
	PRIMARY KEY (credential_id), 
	FOREIGN KEY(user_id) REFERENCES users (id)
);

CREATE INDEX ix_a2a_tasks_agent_context ON a2a_tasks (agent_id, context_id);

CREATE INDEX ix_a2a_tasks_team_id ON a2a_tasks (team_id);

CREATE UNIQUE INDEX ix_api_keys_hashed_key ON api_keys (hashed_key);

CREATE INDEX ix_api_keys_lineage_id ON api_keys (lineage_id);

CREATE INDEX ix_audit_logs_request_id ON audit_logs (request_id);

CREATE INDEX ix_audit_logs_team_id ON audit_logs (team_id);

CREATE INDEX ix_audit_logs_ts ON audit_logs (ts);

CREATE INDEX ix_deleted_entities_deleted_at ON deleted_entities (deleted_at);

CREATE INDEX ix_deleted_entities_kind_deleted_at ON deleted_entities (kind, deleted_at);

CREATE INDEX ix_deleted_entities_kind_lineage_id ON deleted_entities (kind, lineage_id);

CREATE INDEX ix_deleted_entities_team_id ON deleted_entities (team_id);

CREATE INDEX ix_inference_audit_api_key_id ON inference_audit (api_key_id);

CREATE INDEX ix_inference_audit_model ON inference_audit (model);

CREATE INDEX ix_inference_audit_request_id ON inference_audit (request_id);

CREATE INDEX ix_inference_audit_ts ON inference_audit (ts);

CREATE UNIQUE INDEX ix_operator_tokens_hashed_token ON operator_tokens (hashed_token);

CREATE INDEX ix_operator_tokens_revoked ON operator_tokens (revoked);

CREATE INDEX ix_tool_call_logs_api_key_id ON tool_call_logs (api_key_id);

CREATE INDEX ix_tool_call_logs_tool_name_ts ON tool_call_logs (tool_name, ts);

CREATE INDEX ix_tool_call_logs_ts ON tool_call_logs (ts);

CREATE INDEX ix_usage_logs_agent_ts ON usage_logs (agent, ts);

CREATE INDEX ix_usage_logs_api_key_id_ts ON usage_logs (api_key_id, ts);

CREATE INDEX ix_usage_logs_end_user_ts ON usage_logs (end_user, ts);

CREATE INDEX ix_usage_logs_model_ts ON usage_logs (model, ts);

CREATE INDEX ix_usage_logs_provider_id_ts ON usage_logs (provider_id, ts);

CREATE INDEX ix_usage_logs_request_id ON usage_logs (request_id);

CREATE INDEX ix_usage_logs_team_id_ts ON usage_logs (team_id, ts);

CREATE INDEX ix_usage_logs_ts ON usage_logs (ts);

CREATE INDEX ix_usage_logs_user_id_team_id ON usage_logs (user_id, team_id, ts);

CREATE INDEX ix_usage_rollup_hourly_bucket ON usage_rollup_hourly (bucket);

CREATE UNIQUE INDEX ix_users_external_id ON users (external_id);

CREATE INDEX ix_webauthn_credentials_user_id ON webauthn_credentials (user_id);
