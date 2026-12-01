CREATE TABLE public.a2a_tasks (
    agent_id character varying NOT NULL,
    task_id character varying NOT NULL,
    api_key_id character varying NOT NULL,
    team_id character varying NOT NULL,
    org_id character varying,
    context_id character varying,
    created_at timestamp with time zone NOT NULL
);
CREATE TABLE public.admin_credentials (
    user_id character varying NOT NULL,
    password_hash character varying,
    totp_secret character varying,
    totp_confirmed boolean NOT NULL,
    totp_last_counter integer NOT NULL,
    updated_at timestamp with time zone NOT NULL
);
CREATE TABLE public.alert_states (
    id integer NOT NULL,
    scope character varying NOT NULL,
    scope_id character varying NOT NULL,
    threshold_pct integer NOT NULL,
    period character varying NOT NULL,
    limit_value double precision NOT NULL,
    spend_at_fire double precision NOT NULL,
    fired_at timestamp with time zone NOT NULL
);
CREATE SEQUENCE public.alert_states_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;
ALTER SEQUENCE public.alert_states_id_seq OWNED BY public.alert_states.id;
CREATE TABLE public.api_keys (
    id character varying NOT NULL,
    team_id character varying NOT NULL,
    user_id character varying NOT NULL,
    hashed_key character varying NOT NULL,
    prefix character varying NOT NULL,
    name character varying NOT NULL,
    allowed_models json NOT NULL,
    budget_limit double precision,
    spend double precision NOT NULL,
    rate_limit integer,
    allow_non_eu boolean NOT NULL,
    expires_at timestamp with time zone,
    revoked boolean NOT NULL,
    tpm_limit integer,
    created_at timestamp with time zone,
    ip_allowlist json DEFAULT '[]'::json NOT NULL,
    allowed_mcp_servers json DEFAULT '[]'::json NOT NULL,
    audit_content boolean DEFAULT false NOT NULL,
    risk_class character varying,
    use_case character varying,
    mcp_rate_limit integer,
    allowed_mcp_tools json DEFAULT '[]'::json NOT NULL,
    allowed_a2a_agents json DEFAULT '[]'::json NOT NULL,
    a2a_rate_limit integer,
    limit_policy character varying,
    lineage_id character varying
);
CREATE TABLE public.audit_logs (
    id integer NOT NULL,
    actor character varying NOT NULL,
    action character varying NOT NULL,
    target character varying NOT NULL,
    ts timestamp with time zone NOT NULL,
    team_id character varying,
    prev_hash character varying,
    row_hash character varying,
    request_id character varying
);
CREATE SEQUENCE public.audit_logs_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;
ALTER SEQUENCE public.audit_logs_id_seq OWNED BY public.audit_logs.id;
CREATE TABLE public.deleted_entities (
    id integer NOT NULL,
    kind character varying NOT NULL,
    entity_id character varying NOT NULL,
    name character varying NOT NULL,
    team_id character varying,
    org_id character varying,
    user_id character varying,
    prefix character varying,
    spend double precision NOT NULL,
    deleted_by character varying NOT NULL,
    deleted_at timestamp with time zone NOT NULL,
    lineage_id character varying
);
CREATE SEQUENCE public.deleted_entities_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;
ALTER SEQUENCE public.deleted_entities_id_seq OWNED BY public.deleted_entities.id;
CREATE TABLE public.inference_audit (
    id integer NOT NULL,
    api_key_id character varying NOT NULL,
    team_id character varying,
    org_id character varying,
    risk_class character varying,
    use_case character varying,
    model character varying NOT NULL,
    upstream_model character varying,
    protocol character varying,
    prompt text,
    response text,
    finish_reason character varying,
    tokens_in integer DEFAULT 0 NOT NULL,
    tokens_out integer DEFAULT 0 NOT NULL,
    ts timestamp with time zone NOT NULL,
    request_id character varying
);
CREATE SEQUENCE public.inference_audit_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;
ALTER SEQUENCE public.inference_audit_id_seq OWNED BY public.inference_audit.id;
CREATE TABLE public.master_credential (
    id integer NOT NULL,
    totp_secret character varying,
    totp_confirmed boolean NOT NULL,
    totp_last_counter integer NOT NULL,
    updated_at timestamp with time zone NOT NULL
);
CREATE SEQUENCE public.master_credential_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;
ALTER SEQUENCE public.master_credential_id_seq OWNED BY public.master_credential.id;
CREATE TABLE public.mcp_oauth_tokens (
    server_id character varying NOT NULL,
    access_token character varying NOT NULL,
    refresh_token character varying,
    expires_at timestamp with time zone,
    updated_at timestamp with time zone NOT NULL
);
CREATE TABLE public.operator_tokens (
    id character varying NOT NULL,
    name character varying NOT NULL,
    hashed_token character varying NOT NULL,
    prefix character varying NOT NULL,
    permissions json NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    revoked boolean NOT NULL,
    created_at timestamp with time zone NOT NULL,
    revoked_at timestamp with time zone
);
CREATE TABLE public.organizations (
    id character varying NOT NULL,
    name character varying NOT NULL,
    allow_non_eu boolean NOT NULL,
    budget_limit double precision,
    spend double precision NOT NULL
);
CREATE TABLE public.rollup_watermarks (
    name character varying NOT NULL,
    watermark character varying NOT NULL
);
CREATE TABLE public.schema_version (
    version character varying(32) NOT NULL
);
CREATE TABLE public.team_membership (
    team_id character varying NOT NULL,
    user_id character varying NOT NULL,
    role character varying
);
CREATE TABLE public.teams (
    id character varying NOT NULL,
    org_id character varying NOT NULL,
    name character varying NOT NULL,
    budget_limit double precision,
    spend double precision NOT NULL,
    use_case character varying,
    risk_class character varying,
    annex_iii boolean DEFAULT false NOT NULL,
    owner character varying,
    contact character varying,
    audit_content boolean DEFAULT false NOT NULL,
    allowed_models json DEFAULT '[]'::json NOT NULL,
    limit_policy character varying,
    guardrail_policy character varying,
    member_budget double precision,
    member_budget_period character varying,
    rpm_limit integer,
    tpm_limit integer,
    mcp_rpm_limit integer,
    member_limit_policy character varying
);
CREATE TABLE public.tool_call_logs (
    id integer NOT NULL,
    api_key_id character varying NOT NULL,
    team_id character varying,
    org_id character varying,
    model character varying NOT NULL,
    provider_id character varying,
    agent character varying,
    session_id character varying,
    tool_name character varying NOT NULL,
    count integer NOT NULL,
    ts timestamp with time zone NOT NULL
);
CREATE SEQUENCE public.tool_call_logs_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;
ALTER SEQUENCE public.tool_call_logs_id_seq OWNED BY public.tool_call_logs.id;
CREATE TABLE public.usage_logs (
    id integer NOT NULL,
    api_key_id character varying NOT NULL,
    model character varying NOT NULL,
    tokens_in integer NOT NULL,
    tokens_out integer NOT NULL,
    cost double precision NOT NULL,
    latency_ms integer NOT NULL,
    end_user character varying,
    ts timestamp with time zone NOT NULL,
    team_id character varying,
    org_id character varying,
    provider_id character varying,
    upstream_model character varying,
    protocol character varying,
    stream boolean DEFAULT false NOT NULL,
    finish_reason character varying,
    tool_call_count integer DEFAULT 0 NOT NULL,
    agent character varying,
    session_id character varying,
    cached_tokens integer DEFAULT 0 NOT NULL,
    ttft_ms integer,
    provider_type character varying,
    reference_cost double precision,
    user_id character varying,
    risk_class character varying,
    use_case character varying,
    status character varying DEFAULT 'success'::character varying NOT NULL,
    shadow boolean DEFAULT false NOT NULL,
    status_code integer,
    request_id character varying,
    cache_write_tokens integer DEFAULT 0 NOT NULL,
    reasoning_tokens integer DEFAULT 0 NOT NULL
);
CREATE SEQUENCE public.usage_logs_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;
ALTER SEQUENCE public.usage_logs_id_seq OWNED BY public.usage_logs.id;
CREATE TABLE public.usage_rollup_hourly (
    id integer NOT NULL,
    bucket character varying NOT NULL,
    team_id character varying NOT NULL,
    model character varying NOT NULL,
    provider_id character varying NOT NULL,
    status character varying NOT NULL,
    requests integer NOT NULL,
    tokens_in integer NOT NULL,
    tokens_out integer NOT NULL,
    cost double precision NOT NULL,
    tool_calls integer NOT NULL,
    latency_ms_sum double precision NOT NULL,
    ttft_ms_sum double precision NOT NULL,
    ttft_count integer NOT NULL,
    local_savings double precision NOT NULL,
    tokens_local integer NOT NULL,
    tokens_cloud integer NOT NULL,
    cached_tokens integer DEFAULT 0 NOT NULL,
    cache_write_tokens integer DEFAULT 0 NOT NULL,
    reasoning_tokens integer DEFAULT 0 NOT NULL
);
CREATE SEQUENCE public.usage_rollup_hourly_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;
ALTER SEQUENCE public.usage_rollup_hourly_id_seq OWNED BY public.usage_rollup_hourly.id;
CREATE TABLE public.users (
    id character varying NOT NULL,
    org_id character varying NOT NULL,
    type character varying NOT NULL,
    role character varying NOT NULL,
    email character varying,
    source character varying,
    disabled boolean DEFAULT false NOT NULL,
    external_id character varying
);
CREATE TABLE public.webauthn_credentials (
    credential_id character varying NOT NULL,
    user_id character varying NOT NULL,
    public_key character varying NOT NULL,
    sign_count integer NOT NULL,
    label character varying NOT NULL,
    created_at timestamp with time zone NOT NULL
);
ALTER TABLE ONLY public.alert_states ALTER COLUMN id SET DEFAULT nextval('public.alert_states_id_seq'::regclass);
ALTER TABLE ONLY public.audit_logs ALTER COLUMN id SET DEFAULT nextval('public.audit_logs_id_seq'::regclass);
ALTER TABLE ONLY public.deleted_entities ALTER COLUMN id SET DEFAULT nextval('public.deleted_entities_id_seq'::regclass);
ALTER TABLE ONLY public.inference_audit ALTER COLUMN id SET DEFAULT nextval('public.inference_audit_id_seq'::regclass);
ALTER TABLE ONLY public.master_credential ALTER COLUMN id SET DEFAULT nextval('public.master_credential_id_seq'::regclass);
ALTER TABLE ONLY public.tool_call_logs ALTER COLUMN id SET DEFAULT nextval('public.tool_call_logs_id_seq'::regclass);
ALTER TABLE ONLY public.usage_logs ALTER COLUMN id SET DEFAULT nextval('public.usage_logs_id_seq'::regclass);
ALTER TABLE ONLY public.usage_rollup_hourly ALTER COLUMN id SET DEFAULT nextval('public.usage_rollup_hourly_id_seq'::regclass);
ALTER TABLE ONLY public.a2a_tasks
    ADD CONSTRAINT a2a_tasks_pkey PRIMARY KEY (agent_id, task_id);
ALTER TABLE ONLY public.admin_credentials
    ADD CONSTRAINT admin_credentials_pkey PRIMARY KEY (user_id);
ALTER TABLE ONLY public.alert_states
    ADD CONSTRAINT alert_states_pkey PRIMARY KEY (id);
ALTER TABLE ONLY public.api_keys
    ADD CONSTRAINT api_keys_pkey PRIMARY KEY (id);
ALTER TABLE ONLY public.audit_logs
    ADD CONSTRAINT audit_logs_pkey PRIMARY KEY (id);
ALTER TABLE ONLY public.deleted_entities
    ADD CONSTRAINT deleted_entities_pkey PRIMARY KEY (id);
ALTER TABLE ONLY public.inference_audit
    ADD CONSTRAINT inference_audit_pkey PRIMARY KEY (id);
ALTER TABLE ONLY public.master_credential
    ADD CONSTRAINT master_credential_pkey PRIMARY KEY (id);
ALTER TABLE ONLY public.mcp_oauth_tokens
    ADD CONSTRAINT mcp_oauth_tokens_pkey PRIMARY KEY (server_id);
ALTER TABLE ONLY public.operator_tokens
    ADD CONSTRAINT operator_tokens_pkey PRIMARY KEY (id);
ALTER TABLE ONLY public.organizations
    ADD CONSTRAINT organizations_pkey PRIMARY KEY (id);
ALTER TABLE ONLY public.rollup_watermarks
    ADD CONSTRAINT rollup_watermarks_pkey PRIMARY KEY (name);
ALTER TABLE ONLY public.schema_version
    ADD CONSTRAINT schema_version_pkc PRIMARY KEY (version);
ALTER TABLE ONLY public.team_membership
    ADD CONSTRAINT team_membership_pkey PRIMARY KEY (team_id, user_id);
ALTER TABLE ONLY public.teams
    ADD CONSTRAINT teams_pkey PRIMARY KEY (id);
ALTER TABLE ONLY public.tool_call_logs
    ADD CONSTRAINT tool_call_logs_pkey PRIMARY KEY (id);
ALTER TABLE ONLY public.alert_states
    ADD CONSTRAINT uq_alert_state UNIQUE (scope, scope_id, threshold_pct, period);
ALTER TABLE ONLY public.usage_rollup_hourly
    ADD CONSTRAINT uq_usage_rollup_hourly UNIQUE (bucket, team_id, model, provider_id, status);
ALTER TABLE ONLY public.usage_logs
    ADD CONSTRAINT usage_logs_pkey PRIMARY KEY (id);
ALTER TABLE ONLY public.usage_rollup_hourly
    ADD CONSTRAINT usage_rollup_hourly_pkey PRIMARY KEY (id);
ALTER TABLE ONLY public.users
    ADD CONSTRAINT users_pkey PRIMARY KEY (id);
ALTER TABLE ONLY public.webauthn_credentials
    ADD CONSTRAINT webauthn_credentials_pkey PRIMARY KEY (credential_id);
CREATE INDEX ix_a2a_tasks_agent_context ON public.a2a_tasks USING btree (agent_id, context_id);
CREATE INDEX ix_a2a_tasks_team_id ON public.a2a_tasks USING btree (team_id);
CREATE UNIQUE INDEX ix_api_keys_hashed_key ON public.api_keys USING btree (hashed_key);
CREATE INDEX ix_api_keys_lineage_id ON public.api_keys USING btree (lineage_id);
CREATE INDEX ix_audit_logs_request_id ON public.audit_logs USING btree (request_id);
CREATE INDEX ix_audit_logs_team_id ON public.audit_logs USING btree (team_id);
CREATE INDEX ix_audit_logs_ts ON public.audit_logs USING btree (ts);
CREATE INDEX ix_deleted_entities_deleted_at ON public.deleted_entities USING btree (deleted_at);
CREATE INDEX ix_deleted_entities_kind_deleted_at ON public.deleted_entities USING btree (kind, deleted_at);
CREATE INDEX ix_deleted_entities_kind_lineage_id ON public.deleted_entities USING btree (kind, lineage_id);
CREATE INDEX ix_deleted_entities_team_id ON public.deleted_entities USING btree (team_id);
CREATE INDEX ix_inference_audit_api_key_id ON public.inference_audit USING btree (api_key_id);
CREATE INDEX ix_inference_audit_model ON public.inference_audit USING btree (model);
CREATE INDEX ix_inference_audit_request_id ON public.inference_audit USING btree (request_id);
CREATE INDEX ix_inference_audit_ts ON public.inference_audit USING btree (ts);
CREATE UNIQUE INDEX ix_operator_tokens_hashed_token ON public.operator_tokens USING btree (hashed_token);
CREATE INDEX ix_operator_tokens_revoked ON public.operator_tokens USING btree (revoked);
CREATE INDEX ix_tool_call_logs_api_key_id ON public.tool_call_logs USING btree (api_key_id);
CREATE INDEX ix_tool_call_logs_tool_name_ts ON public.tool_call_logs USING btree (tool_name, ts);
CREATE INDEX ix_tool_call_logs_ts ON public.tool_call_logs USING btree (ts);
CREATE INDEX ix_usage_logs_agent_ts ON public.usage_logs USING btree (agent, ts);
CREATE INDEX ix_usage_logs_api_key_id_ts ON public.usage_logs USING btree (api_key_id, ts);
CREATE INDEX ix_usage_logs_end_user_ts ON public.usage_logs USING btree (end_user, ts);
CREATE INDEX ix_usage_logs_model_ts ON public.usage_logs USING btree (model, ts);
CREATE INDEX ix_usage_logs_provider_id_ts ON public.usage_logs USING btree (provider_id, ts);
CREATE INDEX ix_usage_logs_request_id ON public.usage_logs USING btree (request_id);
CREATE INDEX ix_usage_logs_team_id_ts ON public.usage_logs USING btree (team_id, ts);
CREATE INDEX ix_usage_logs_ts ON public.usage_logs USING btree (ts);
CREATE INDEX ix_usage_logs_user_id_team_id ON public.usage_logs USING btree (user_id, team_id, ts);
CREATE INDEX ix_usage_rollup_hourly_bucket ON public.usage_rollup_hourly USING btree (bucket);
CREATE UNIQUE INDEX ix_users_external_id ON public.users USING btree (external_id);
CREATE INDEX ix_webauthn_credentials_user_id ON public.webauthn_credentials USING btree (user_id);
ALTER TABLE ONLY public.admin_credentials
    ADD CONSTRAINT admin_credentials_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.users(id);
ALTER TABLE ONLY public.team_membership
    ADD CONSTRAINT team_membership_team_id_fkey FOREIGN KEY (team_id) REFERENCES public.teams(id);
ALTER TABLE ONLY public.team_membership
    ADD CONSTRAINT team_membership_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.users(id);
ALTER TABLE ONLY public.teams
    ADD CONSTRAINT teams_org_id_fkey FOREIGN KEY (org_id) REFERENCES public.organizations(id);
ALTER TABLE ONLY public.users
    ADD CONSTRAINT users_org_id_fkey FOREIGN KEY (org_id) REFERENCES public.organizations(id);
ALTER TABLE ONLY public.webauthn_credentials
    ADD CONSTRAINT webauthn_credentials_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.users(id);
