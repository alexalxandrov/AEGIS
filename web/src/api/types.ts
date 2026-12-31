export interface Org {
  id: number;
  name: string;
  created?: number;
  assets?: number;
  findings_open?: number;
}

export interface Seed {
  id: number;
  org_id: number;
  kind: string;
  value: string;
  verified: number;
  created?: number;
}

export interface Asset {
  id: number;
  org_id: number;
  kind: string;
  value: string;
  scope: string;
  existence_conf?: number;
  attribution_conf?: number;
  first_seen?: number;
  last_seen?: number;
}

export interface AssetDetail extends Asset {
  observations: Observation[];
  findings: Finding[];
  edges: Edge[];
  scope_history: ScopeDecision[];
}

export interface Observation {
  id: number;
  asset_id: number;
  source: string;
  key: string;
  evidence_hash?: string;
  payload_json?: string;
  created?: number;
}

export interface FindingEvidenceRef {
  id: number;
  source: string;
  key: string;
  first_seen?: number | null;
  last_confirmed?: number | null;
  ttl?: number | null;
  expires_at?: number | null;
  freshness?: "fresh" | "expired" | "unknown" | string;
}

export interface FindingHistoryEvent {
  id: number;
  finding_id: number;
  observed_at: number;
  event_type: string;
  previous_state?: string | null;
  new_state?: string | null;
  obs_ids: number[] | string;
  evidence_obs_ids?: number[];
  evidence_refs?: FindingEvidenceRef[];
  severity?: string | null;
  text?: string | null;
  note?: string | null;
  identity_key?: string | null;
  rule_version?: string;
  occurrence_count?: number;
  classification?: "fact" | "warning" | "hypothesis" | "unclassified" | string;
  proof_class?: string;
}

export interface FindingHistoryPage {
  finding_id: number;
  items: FindingHistoryEvent[];
  limit: number;
  order?: "asc" | "desc";
  has_more: boolean;
  next_after_id?: number | null;
  next_before_id?: number | null;
}

export interface Remediation {
  id: number;
  org_id: number;
  finding_id: number;
  owner: string | null;
  proposed_action: string;
  status: "planned" | "fixed_unverified" | "verification_pending" | "verified" | "failed" | "stale" | "cancelled";
  created: number;
  updated: number;
  verification_run_id: number | null;
  verified_source_evaluation_id: number | null;
  verification_note: string | null;
}

export interface RemediationEvent {
  id: number;
  remediation_id: number;
  observed_at: number;
  event_type: string;
  previous_status: string | null;
  new_status: string | null;
  actor: string;
  note: string | null;
  run_id: number | null;
  source_evaluation_ids: number[];
  evidence_ids: number[];
  details: Record<string, unknown>;
}

export interface RemediationHistoryPage {
  remediation_id: number;
  items: RemediationEvent[];
  limit: number;
  has_more: boolean;
  next_after_id: number | null;
}

export interface FindingRevalidationResult {
  finding_id: number;
  run_id: number;
  asset_id: number;
  status: string;
  mode: "passive" | string;
  sources: string[];
  unsupported_sources: string[];
  already_queued: boolean;
  active_scans_started: false;
  lifecycle_note?: string;
}

export interface Finding {
  id: number;
  asset_id: number;
  kind: string;
  severity: string;
  state: string;
  text: string;
  note?: string;
  obs_ids?: string;
  asset_value?: string;
  asset_kind?: string;
  asset_scope?: string;
  org_id?: number;
  observations?: Observation[];
  risk?: RiskAssessment;
  classification?: "fact" | "warning" | "hypothesis" | "unclassified" | string;
  proof_class?: string;
  is_hypothesis?: boolean | number;
  rule_version?: string;
  identity_key?: string | null;
  occurrence_count?: number;
  first_seen?: number | null;
  last_seen?: number | null;
  evidence_count?: number;
  evidence_ids_total?: number;
  evidence_obs_ids?: number[];
  evidence_sources?: string[];
  evidence_refs?: FindingEvidenceRef[];
  evidence_refs_truncated?: boolean;
  evidence_refs_complete?: boolean;
  evidence_ids_invalid?: number;
  evidence_freshness?: "fresh" | "expired" | "mixed" | "unknown" | string;
  evidence_freshness_checked_at?: number;
  revalidation_status?: "current" | "partial" | "required" | "unknown" | string;
  needs_revalidation?: boolean;
}

export interface Edge {
  id: number;
  src: number;
  dst: number;
  kind: string;
  src_value?: string;
  src_kind?: string;
  dst_value?: string;
  dst_kind?: string;
  last_seen?: number;
}

export interface ScopeDecision {
  id: number;
  asset_id: number;
  old_scope: string;
  new_scope: string;
  actor?: string;
  method?: string;
  note?: string;
  created?: number;
}

export interface Paginated<T> {
  total: number;
  page?: number;
  page_size?: number;
  items: T[];
}

export interface Overview {
  org_id: number;
  assets_total: number;
  scopes: Record<string, number>;
  kinds: Record<string, number>;
  risk: RiskOverview;
  changes_period: number;
  last_scan: ScanRun | null;
  top_findings: Finding[];
  events: ChangeEvent[];
  sources: { available: number; total: number };
  growth: { t: number; new_assets: number }[];
  ollama: OllamaStatus;
}

export interface BaselineMetricProfile {
  status: "ready" | "insufficient_data";
  sample_count: number;
  minimum_samples: number;
  median: number | null;
  mad: number | null;
  robust_sigma: number | null;
  lower_bound: number | null;
  upper_bound: number | null;
}

export interface BaselineMetricEvaluation {
  status: "normal" | "anomaly" | "insufficient_data";
  value: number | null;
  median?: number;
  mad?: number;
  robust_z_score?: number;
  direction?: string;
  lower_bound?: number;
  upper_bound?: number;
  message?: string;
}

export interface BaselineSnapshot {
  id: number;
  org_id: number;
  window_days: number;
  status: "ready" | "insufficient_data";
  evaluation_day: number | null;
  sample_days: string[];
  series: Record<string, { day: string; value: number }[]>;
  metrics: {
    profiles: Record<string, BaselineMetricProfile>;
    evaluation_day: string | null;
    evaluation_values: Record<string, number | null>;
    anomalies: Record<string, BaselineMetricEvaluation>;
    minimum_sample_days: number;
    anomaly_threshold: number;
  };
  created: number;
}

export interface BaselineModelResult {
  initialized: boolean;
  status: "not_initialized" | "ready" | "insufficient_data";
  snapshot: BaselineSnapshot | null;
}

export interface RiskOverview {
  score?: number;
  level?: string;
  open_findings?: number;
  by_severity?: Record<string, number>;
  factors?: unknown[];
}

export interface RiskAssessment {
  score?: number;
  level?: string;
  factors?: { name: string; value?: unknown; delta?: number }[];
  rationale?: string;
}

export interface ChangeEvent {
  id: number;
  org_id: number;
  asset_id?: number;
  kind: string;
  severity?: string;
  text?: string;
  created: number;
  asset_value?: string;
  run_id?: number;
}

export interface WorkerHealth {
  observed_at: number;
  scheduler: {
    running: boolean;
    stopping: boolean;
    poll_seconds: number;
    last_success_at: number | null;
    last_success_age_seconds: number | null;
    last_error: string | null;
    last_error_at: number | null;
  };
  workers: {
    active_count: number;
    active_run_ids: number[];
  };
  queue: {
    queued: number;
    due: number;
    running: number;
    expired_leases: number;
    oldest_queued_at: number | null;
    oldest_queued_age_seconds: number | null;
    oldest_running_heartbeat_at: number | null;
    oldest_running_heartbeat_age_seconds: number | null;
  };
}

export interface ServiceAvailabilitySample {
  id: number;
  service_asset_id: number;
  certificate_asset_id: number | null;
  run_id: number | null;
  sample_kind: "service" | "certificate";
  checked: number;
  reachable: number;
  probe_duration_ms: number;
  tls_state: "not_checked" | "valid" | "invalid" | "error";
  error_class: string | null;
  service_value: string;
}

export interface ServiceAvailabilitySummary {
  sample_count: number;
  reachable_count: number;
  unreachable_count: number;
  availability_percent: number | null;
  p50_ms: number | null;
  p95_ms: number | null;
  tls_invalid_count: number;
  tls_error_count: number;
  error_count: number;
  last_checked: number | null;
}

export interface ServiceAvailabilityService extends ServiceAvailabilitySummary {
  service_asset_id: number;
  service_value: string;
}

export interface ServiceAvailabilityResponse {
  org_id: number;
  window_hours: number;
  summary: ServiceAvailabilitySummary;
  services: ServiceAvailabilityService[];
  samples: ServiceAvailabilitySample[];
  total_sample_count: number;
  truncated: boolean;
}

export interface MonitoringSchedule {
  id: number;
  org_id: number;
  asset_id: number;
  asset_kind: string;
  asset_value: string;
  asset_scope: string;
  cadence_tier: string;
  interval_seconds: number;
  mode: string;
  enabled: number;
  next_run_at: number;
  last_run_id?: number | null;
  last_run_status?: string | null;
  sources?: string[];
}

export interface SourceEvaluation {
  id: number;
  run_id: number;
  org_id: number;
  source: string;
  dataset_key: string;
  asset_ids: number[];
  status: string;
  coverage_complete: boolean;
  absence_authoritative: boolean;
  started?: number;
  finished?: number;
  details?: Record<string, unknown>;
}

export interface ScanRun {
  id: number;
  org_id: number;
  mode: string;
  status: string;
  stage: string;
  message?: string;
  error?: string;
  created?: number;
  finished?: number;
  progress_done?: number;
  progress_total?: number;
  sources?: string[];
  stats?: Record<string, unknown>;
  tasks?: ScanTask[];
  source_evaluations?: SourceEvaluation[];
  cancel_requested?: number;
}

export interface ScanTask {
  id: number;
  run_id: number;
  source: string;
  status: string;
  error?: string;
  started?: number;
  finished?: number;
}

export interface SourceContract {
  status: "complete" | "partial";
  complete: boolean;
  missing: string[];
  health_strategy: string | null;
  timeout_seconds: number;
  refresh_policy: string | number | null;
  retry_policy: unknown;
  terms_reviewed_at: string | null;
}

export interface SourceHealthEvent {
  id: number;
  source: string;
  checked: number;
  status: "healthy" | "degraded" | "unavailable" | "unknown";
  ok: number;
  latency_ms: number | null;
  check_mode: string;
  failure_class: string | null;
  note: string;
}

export interface SourceHealthHistory {
  source: string;
  items: SourceHealthEvent[];
  limit: number;
  has_more: boolean;
  next_before_id: number | null;
}

export interface SourceRegistry {
  name: string;
  category?: string;
  mode?: string;
  available: number;
  health_ok?: number | null;
  health_status?: string | null;
  last_check?: number;
  last_success?: number;
  last_error?: string | null;
  last_latency_ms?: number | null;
  last_check_mode?: string | null;
  last_failure_class?: string | null;
  description?: string;
  capabilities?: string[];
  license_note?: string | null;
  contract?: SourceContract;
  health_event_count?: number;
}

export interface Exclusion {
  id: number;
  org_id: number;
  kind: string;
  pattern: string;
  note?: string;
  created?: number;
}

export interface GraphData {
  nodes: Asset[];
  edges: Edge[];
  truncated: boolean;
  depth: number;
}

export interface SearchResult {
  assets: Pick<Asset, "id" | "org_id" | "kind" | "value" | "scope">[];
  findings: {
    id: number;
    kind: string;
    severity: string;
    text: string;
    org_id: number;
    value: string;
  }[];
}

export interface OllamaStatus {
  available: boolean;
  url?: string;
  models: string[];
  configured_model?: string;
  preferred_present?: boolean;
  warning?: string | null;
}

export interface AIResponse {
  answer: string;
  cites: string[];
  insufficient?: boolean;
  model?: string | null;
  error?: string | null;
}

export interface AIHistoryItem {
  id: number;
  org_id: number;
  kind: string;
  question?: string;
  answer?: string;
  cites_json?: string;
  model?: string;
  created?: number;
}

export interface SystemInfo {
  version: string;
  data_dir: string;
  db_path: string;
  model: string;
  ollama: OllamaStatus;
  settings: Record<string, unknown>;
}

export interface Settings {
  theme?: string;
  scan_limit?: number;
  default_hours?: number;
  graph_limit?: number;
}

export interface DiffResult {
  events: ChangeEvent[];
  count: number;
}

export interface ScanCompare {
  only_a: string[];
  only_b: string[];
  both: string[];
  run_a: ScanRun;
  run_b: ScanRun;
}


export interface AssetAttributionChallenge {
  id: number;
  asset_id: number;
  domain?: string;
  txt_name: string;
  txt_value?: string;
  status: "pending" | "verified" | "expired" | "revoked";
  created: number;
  expires_at: number;
  last_checked?: number | null;
  verified_at?: number | null;
  evidence_observation_id?: number | null;
  token_returned_once?: boolean;
  warning?: string;
}

export interface AssetAttributionChallengeVerification {
  challenge_id: number;
  asset_id?: number;
  status: string;
  verified: boolean;
  reason?: string;
  evidence_observation_id?: number;
  existence_confidence?: number;
  attribution_confidence?: number;
  confidence_ttl_seconds?: number;
  message?: string;
  matched_resolver_count?: number;
  resolver_count?: number;
}

export interface AssetAttributionChallengeHistoryEvent {
  id: number;
  challenge_id: number;
  org_id: number;
  asset_id: number;
  observed_at: number;
  event_type: string;
  outcome: string;
  resolver_count: number;
  evidence_observation_id: number | null;
  details: Record<string, unknown>;
}
