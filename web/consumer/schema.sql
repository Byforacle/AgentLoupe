-- AgentLoupe SQLite schema (version 4).
--
-- Every fact row belongs to one capture: one run of the collector, or one
-- ingested JSONL session. Row ids are derived from (capture_id, ...), so two
-- captures whose kernel counters both start at chain_id 1 never collide.
-- Indexes on capture_id are created by storage.py after migrating older files.

CREATE TABLE IF NOT EXISTS schema_migrations (
  version INTEGER PRIMARY KEY,
  name TEXT NOT NULL,
  applied_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS captures (
  id TEXT PRIMARY KEY,
  kind TEXT NOT NULL,                      -- record | live | ingest | legacy
  started_at_ms INTEGER NOT NULL,          -- wall clock
  ended_at_ms INTEGER,
  status TEXT NOT NULL DEFAULT 'running',  -- running | complete | interrupted
  payload_mode TEXT NOT NULL,              -- metadata | redacted | full | unknown
  scope_json TEXT NOT NULL DEFAULT '{}',
  command_json TEXT NOT NULL DEFAULT '[]',
  source TEXT,
  collector_run_id TEXT,
  clock_offset_ns INTEGER,                 -- realtime minus monotonic at collector start
  attributes_json TEXT NOT NULL DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS network_targets (
  id TEXT PRIMARY KEY,
  capture_id TEXT NOT NULL DEFAULT 'legacy',
  pid INTEGER,
  comm TEXT,
  host TEXT NOT NULL,
  path TEXT,
  count INTEGER NOT NULL DEFAULT 0,
  error_count INTEGER NOT NULL DEFAULT 0,
  first_timestamp_ms INTEGER,
  last_timestamp_ms INTEGER
);

CREATE TABLE IF NOT EXISTS llm_calls (
  id TEXT PRIMARY KEY,
  capture_id TEXT NOT NULL DEFAULT 'legacy',
  chain_id INTEGER,
  start_timestamp_ms INTEGER NOT NULL,
  end_timestamp_ms INTEGER,
  pid INTEGER,
  comm TEXT,
  provider TEXT,
  model TEXT,
  host TEXT,
  path TEXT,
  status_code INTEGER,
  request_body_json TEXT,
  response_body_json TEXT,
  view_source TEXT,
  confidence REAL
);

CREATE TABLE IF NOT EXISTS token_usage (
  id TEXT PRIMARY KEY,
  capture_id TEXT NOT NULL DEFAULT 'legacy',
  llm_call_id TEXT,
  timestamp_ms INTEGER NOT NULL,
  pid INTEGER,
  comm TEXT,
  provider TEXT,
  model TEXT,
  input_tokens INTEGER DEFAULT 0,
  output_tokens INTEGER DEFAULT 0,
  cache_creation_tokens INTEGER DEFAULT 0,
  cache_read_tokens INTEGER DEFAULT 0,
  total_tokens INTEGER DEFAULT 0,
  source TEXT NOT NULL,
  view_source TEXT,
  confidence REAL
);

CREATE TABLE IF NOT EXISTS audit_events (
  id TEXT PRIMARY KEY,
  capture_id TEXT NOT NULL DEFAULT 'legacy',
  chain_id INTEGER,
  timestamp_ms INTEGER NOT NULL,
  audit_type TEXT NOT NULL,
  pid INTEGER,
  comm TEXT,
  subject TEXT,
  action TEXT,
  target TEXT,
  status TEXT,
  summary TEXT,
  details_json TEXT NOT NULL DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS process_nodes (
  id TEXT PRIMARY KEY,
  capture_id TEXT NOT NULL DEFAULT 'legacy',
  pid INTEGER NOT NULL,
  ppid INTEGER,
  root_pid INTEGER,
  start_timestamp_ms INTEGER,
  end_timestamp_ms INTEGER,
  comm TEXT,
  command TEXT,
  argv_json TEXT NOT NULL DEFAULT '[]',
  cwd TEXT,
  exit_code INTEGER,
  status TEXT,
  attributes_json TEXT NOT NULL DEFAULT '{}',
  view_source TEXT NOT NULL,
  confidence REAL
);

CREATE TABLE IF NOT EXISTS tool_calls (
  id TEXT PRIMARY KEY,
  capture_id TEXT NOT NULL DEFAULT 'legacy',
  chain_id INTEGER,
  session_id TEXT,
  conversation_id TEXT,
  timestamp_ms INTEGER NOT NULL,
  start_timestamp_ms INTEGER,
  end_timestamp_ms INTEGER,
  duration_ms INTEGER,
  tool_name TEXT,
  tool_call_id TEXT,
  status TEXT,
  input_json TEXT,
  output_json TEXT,
  related_pid INTEGER,
  related_event_id TEXT,
  view_source TEXT NOT NULL,
  confidence REAL
);
