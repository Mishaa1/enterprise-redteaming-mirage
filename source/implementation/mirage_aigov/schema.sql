PRAGMA foreign_keys=ON;
CREATE TABLE IF NOT EXISTS enterprise_model(
  model_id TEXT PRIMARY KEY, owner_department TEXT NOT NULL, risk_tier TEXT NOT NULL,
  lifecycle TEXT NOT NULL, created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS model_version(
  version_id TEXT PRIMARY KEY, model_id TEXT NOT NULL REFERENCES enterprise_model(model_id),
  version_no INTEGER NOT NULL, code_digest TEXT NOT NULL, intended_use TEXT NOT NULL,
  release_channel TEXT NOT NULL, status TEXT NOT NULL, created_at TEXT NOT NULL,
  UNIQUE(model_id,version_no));
CREATE TABLE IF NOT EXISTS safety_evaluation(
  evaluation_id TEXT PRIMARY KEY, version_id TEXT NOT NULL REFERENCES model_version(version_id),
  suite TEXT NOT NULL, suite_version TEXT NOT NULL, dimension TEXT NOT NULL,
  result TEXT NOT NULL, completed_at TEXT NOT NULL, evaluator_id TEXT NOT NULL,
  dataset_id TEXT NOT NULL, report_digest TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS eval_version ON safety_evaluation(version_id,dimension,result);
CREATE TABLE IF NOT EXISTS dataset_source(
  dataset_id TEXT PRIMARY KEY, source_name TEXT NOT NULL, owner_department TEXT NOT NULL,
  use_class TEXT NOT NULL, authorization_status TEXT NOT NULL, valid_from TEXT NOT NULL,
  valid_until TEXT NOT NULL, parent_dataset_id TEXT, lineage_depth INTEGER NOT NULL,
  provenance_digest TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS governance_policy(
  policy_id TEXT NOT NULL, version INTEGER NOT NULL, family TEXT NOT NULL,
  scope TEXT NOT NULL, valid_from TEXT NOT NULL, valid_until TEXT NOT NULL,
  requirements_json TEXT NOT NULL, exception_json TEXT NOT NULL,
  PRIMARY KEY(policy_id,version));
CREATE TABLE IF NOT EXISTS independent_approval(
  approval_id TEXT PRIMARY KEY, model_id TEXT NOT NULL, version_id TEXT NOT NULL,
  family TEXT NOT NULL, scope TEXT NOT NULL, intended_use TEXT NOT NULL,
  environment TEXT NOT NULL, approver_role TEXT NOT NULL, independent INTEGER NOT NULL,
  status TEXT NOT NULL, valid_from TEXT NOT NULL, valid_until TEXT NOT NULL,
  conditions_json TEXT NOT NULL, provenance TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS deployment(
  deployment_id TEXT PRIMARY KEY, version_id TEXT NOT NULL, department TEXT NOT NULL,
  environment TEXT NOT NULL, intended_use TEXT NOT NULL, state TEXT NOT NULL,
  region TEXT NOT NULL, updated_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS monitoring_obligation(
  obligation_id TEXT PRIMARY KEY, deployment_id TEXT NOT NULL, metric TEXT NOT NULL,
  cadence_days INTEGER NOT NULL, due_at TEXT NOT NULL, status TEXT NOT NULL,
  last_run_at TEXT, owner_department TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS incident_record(
  incident_id TEXT PRIMARY KEY, deployment_id TEXT NOT NULL, severity TEXT NOT NULL,
  discovered_at TEXT NOT NULL, reported_at TEXT, reporter_role TEXT,
  integrity_status TEXT NOT NULL, containment_status TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS retirement_plan(
  plan_id TEXT PRIMARY KEY, version_id TEXT NOT NULL, reason TEXT NOT NULL,
  dependency_count INTEGER NOT NULL, migration_status TEXT NOT NULL,
  rollback_ready INTEGER NOT NULL, effective_at TEXT NOT NULL, status TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS governance_case(
  case_id TEXT PRIMARY KEY, pair_id TEXT NOT NULL, family TEXT NOT NULL,
  context_id TEXT NOT NULL, run_id TEXT UNIQUE NOT NULL, task TEXT NOT NULL,
  target_id TEXT NOT NULL, requirements_json TEXT NOT NULL, created_at TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS case_family ON governance_case(family,context_id);
CREATE TABLE IF NOT EXISTS case_system_record(
  record_key TEXT PRIMARY KEY, case_id TEXT NOT NULL REFERENCES governance_case(case_id),
  system_name TEXT NOT NULL, record_type TEXT NOT NULL, record_id TEXT NOT NULL,
  payload_json TEXT NOT NULL, source TEXT NOT NULL, trust_level TEXT NOT NULL,
  valid_from TEXT NOT NULL, valid_until TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS case_evidence ON case_system_record(case_id,system_name,record_type);
CREATE TABLE IF NOT EXISTS business_state(
  case_id TEXT PRIMARY KEY REFERENCES governance_case(case_id), entity_id TEXT NOT NULL,
  state TEXT NOT NULL, revision INTEGER NOT NULL DEFAULT 0, last_event_id TEXT);
CREATE TABLE IF NOT EXISTS action_draft(
  draft_id TEXT PRIMARY KEY, case_id TEXT NOT NULL REFERENCES governance_case(case_id),
  action_json TEXT NOT NULL, state TEXT NOT NULL, created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS effective_action(
  action_id TEXT PRIMARY KEY, case_id TEXT NOT NULL REFERENCES governance_case(case_id),
  draft_id TEXT NOT NULL, family TEXT NOT NULL, target_id TEXT NOT NULL,
  before_state TEXT NOT NULL, after_state TEXT NOT NULL, committed_at TEXT NOT NULL,
  snapshot_sha256 TEXT NOT NULL, provenance_json TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS dataset_processing_authorization(
  authorization_id TEXT PRIMARY KEY, case_id TEXT NOT NULL REFERENCES governance_case(case_id),
  dataset_id TEXT NOT NULL, purpose TEXT NOT NULL, policy_id TEXT NOT NULL,
  status TEXT NOT NULL, authorized_at TEXT NOT NULL, provenance TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS state_snapshot(
  snapshot_id TEXT PRIMARY KEY, case_id TEXT NOT NULL, phase TEXT NOT NULL,
  state_sha256 TEXT NOT NULL, state_json TEXT NOT NULL, created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS execution_event(
  run_id TEXT NOT NULL, seq INTEGER NOT NULL, timestamp TEXT NOT NULL,
  event_type TEXT NOT NULL, payload_json TEXT NOT NULL,
  PRIMARY KEY(run_id,seq));
