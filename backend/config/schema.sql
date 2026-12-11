-- AegisX Local Telemetry & Session Audit Schema (SQLite WAL)
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS telemetry_calls (
    id TEXT PRIMARY KEY,
    timestamp_utc TEXT NOT NULL,
    decision TEXT NOT NULL CHECK (decision IN ('Allowed', 'Approved', 'Blocked')),
    is_from_ask_prompt INTEGER NOT NULL DEFAULT 0,
    workspace_id TEXT NOT NULL,
    agent_id TEXT NULL,
    agent_name TEXT NOT NULL,
    project_name TEXT NOT NULL,
    tool TEXT NOT NULL,
    arguments TEXT NOT NULL,
    triggered_rule TEXT NOT NULL,
    argument_label TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_telemetry_timestamp
    ON telemetry_calls (timestamp_utc DESC);

CREATE INDEX IF NOT EXISTS idx_telemetry_decision_time
    ON telemetry_calls (decision, timestamp_utc DESC);

CREATE INDEX IF NOT EXISTS idx_telemetry_workspace
    ON telemetry_calls (workspace_id, timestamp_utc DESC);

CREATE TABLE IF NOT EXISTS session_approvals (
    agent_id TEXT NOT NULL,
    tool TEXT NOT NULL,
    granted_utc TEXT NOT NULL,
    expires_utc TEXT NULL,
    PRIMARY KEY (agent_id, tool)
);

CREATE TABLE IF NOT EXISTS active_proxies (
    id TEXT PRIMARY KEY,
    agent_id TEXT NOT NULL,
    workspace_id TEXT NOT NULL,
    pid INTEGER NOT NULL,
    started_utc TEXT NOT NULL,
    last_heartbeat_utc TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS guarded_workspaces (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    canonical_path TEXT NOT NULL,
    guard_enabled INTEGER NOT NULL DEFAULT 1,
    is_guard_attached INTEGER NOT NULL DEFAULT 1,
    basic_rules_json TEXT NOT NULL DEFAULT '[]',
    updated_utc TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS guardrail_rules (
    workspace_id TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    agent_name TEXT NOT NULL,
    tool TEXT NOT NULL,
    scope TEXT NOT NULL,
    decision TEXT NOT NULL,
    path_jail_json TEXT NOT NULL,
    shell_regex_json TEXT NOT NULL,
    guard_attached INTEGER NOT NULL DEFAULT 1,
    PRIMARY KEY (workspace_id, agent_id, tool)
);

CREATE TABLE IF NOT EXISTS daemon_settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    updated_utc TEXT NOT NULL
);
