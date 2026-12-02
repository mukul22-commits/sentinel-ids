export type Role = "admin" | "analyst" | "viewer";
export type IncidentStatus = "open" | "in_progress" | "resolved" | "closed";
export type IncidentSeverity = "low" | "medium" | "high" | "critical";
export type ActionType = "block" | "quarantine" | "notify";
export type ActionTargetType = "ip" | "port" | "host" | "email";
export type ActionStatus = "pending" | "executing" | "succeeded" | "failed";
export type SensorStatus = "online" | "offline" | "disabled";

export interface UserRecord {
  id: number;
  email: string;
  username: string;
  full_name: string | null;
  role: Role;
  is_active: boolean;
  company_id?: number | null;
  company_name?: string | null;
  product_tier?: string | null;
  hashed_password: string;
  failed_login_attempts: number;
  locked_until: string | null;
  last_login_at: string | null;
  created_at: string;
}

export interface CompanyRecord {
  id: number;
  company_code: string;
  name: string;
  industry: string | null;
  contact_name: string | null;
  contact_email: string;
  product: string;
  max_sensors: number;
  notes: string | null;
  user_id: number;
  username: string;
  role: Role;
  is_active: boolean;
  created_at: string;
  updated_at: string;
}

export interface TimelineEntry {
  ts: string;
  actor: string;
  action: string;
  note: string | null;
  details: Record<string, unknown> | null;
}

export interface IncidentRecord {
  id: number;
  title: string;
  severity: IncidentSeverity;
  status: IncidentStatus;
  assignee_id: number | null;
  alert_ids: number[];
  timeline: TimelineEntry[];
  created_at: string;
  updated_at: string;
}

export interface ResponseActionRecord {
  id: number;
  incident_id: number;
  action_type: ActionType;
  target_type: ActionTargetType;
  target_value: string;
  status: ActionStatus;
  details: Record<string, unknown>[];
  created_by: number | null;
  executed_at: string | null;
  created_at: string;
}

export interface NotificationRecord {
  id: number;
  user_id: number;
  incident_id: number | null;
  title: string;
  body: string | null;
  severity: string | null;
  read: boolean;
  created_at: string;
}

export interface SensorRecord {
  id: number;
  name: string;
  token_hash: string;
  hostname: string | null;
  ip_address: string | null;
  version: string | null;
  status: SensorStatus;
  enabled: boolean;
  config: Record<string, unknown>;
  last_seen_at: string | null;
  created_at: string;
  updated_at: string;
}

export interface PolicyAction {
  action_type: ActionType;
  target_type: ActionTargetType;
  target_value: string;
}

export interface PolicyConditions {
  severity: string[];
  detectors: string[];
  categories: string[];
  min_risk_score: number;
}

export interface ResponsePolicyRecord {
  id: number;
  name: string;
  enabled: boolean;
  conditions: PolicyConditions;
  actions: PolicyAction[];
  cooldown_seconds: number;
  last_triggered_at: number | null;
  created_by: number | null;
  created_at: string;
  updated_at: string;
}

export interface PacketRecord {
  id: number;
  src_ip: string;
  src_port: number | null;
  dst_ip: string;
  dst_port: number | null;
  proto: string;
  length: number;
  flags: string | null;
  payload_hash: string | null;
  raw_ref: string | null;
  ts: string;
  payload_bytes?: Buffer;
}

export interface AlertRecord {
  id: number;
  title: string;
  rule_id: number | null;
  detector: string;
  severity: IncidentSeverity;
  status: IncidentStatus;
  category: string;
  src_ip: string;
  src_port: number | null;
  dst_ip: string;
  dst_port: number | null;
  risk_score: number;
  sensor_id: number | null;
  siem_exported_at: string | null;
  details: Record<string, unknown>;
  created_at: string;
}

export interface RuleRecord {
  id: number;
  name: string;
  description: string | null;
  yaml_content: string;
  category: string;
  severity: IncidentSeverity;
  enabled: boolean;
  version: number;
  created_at: string;
  updated_at: string;
}

export interface IOCRecord {
  id: number;
  type: "ip" | "domain" | "hash" | "url";
  value: string;
  source: string;
  confidence: number;
  created_at: string;
  updated_at: string;
}

export interface CaptureRunRecord {
  id: number;
  adapter: string;
  sensor_id: number | null;
  status: "running" | "succeeded" | "failed" | "skipped";
  packets_ingested: number;
  alerts_generated: number;
  error: string | null;
  started_at: string;
  finished_at: string | null;
}

export interface SiemExportRunRecord {
  id: number;
  status: string;
  alerts_exported: number;
  started_at: string | null;
  finished_at: string | null;
  error: string | null;
}

export interface UebaProfile {
  samples: number;
  mean_length: number;
  std_length: number;
  dst_ips: string[];
  dst_ports: string[];
  protos: string[];
}
