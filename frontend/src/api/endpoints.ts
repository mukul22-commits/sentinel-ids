import { api, clearTokens, setTokens } from "./client";
import type {
  ActionStatus,
  ActionType,
  ActionTargetType,
  AutoencoderStatus,
  Company,
  ConnectorStatus,
  FleetSummary,
  Incident,
  IncidentSeverity,
  IncidentStatus,
  MlStatus,
  Notification,
  OidcAuthorize,
  OidcConfig,
  Packet,
  PacketIngestSummary,
  Paginated,
  PolicyConditions,
  ResponseAction,
  ResponsePolicy,
  Sensor,
  SensorStatus,
  SiemStatus,
  TokenPair,
  UebaStatus,
  User,
  YaraStatus,
} from "./types";

const BASE = "/api/v1";

export interface LoginInput {
  identifier: string;
  password: string;
}

export interface RegisterInput {
  email: string;
  username: string;
  password: string;
  full_name?: string;
}

export async function login(input: LoginInput): Promise<void> {
  const pair = await api.post<TokenPair>(`${BASE}/auth/login`, input);
  setTokens(pair);
}

export async function register(input: RegisterInput): Promise<User> {
  return api.post<User>(`${BASE}/auth/register`, input);
}

export async function fetchMe(): Promise<User> {
  return api.get<User>(`${BASE}/auth/me`);
}

export async function logout(): Promise<void> {
  try {
    await api.postEmpty<boolean>(`${BASE}/auth/logout`);
  } finally {
    clearTokens();
  }
}

export interface IncidentQuery {
  status?: IncidentStatus;
  severity?: IncidentSeverity;
  assignee_id?: number;
  page?: number;
  page_size?: number;
}

export async function listIncidents(query: IncidentQuery = {}): Promise<Paginated<Incident>> {
  const params = new URLSearchParams();
  if (query.status) params.set("status", query.status);
  if (query.severity) params.set("severity", query.severity);
  if (query.assignee_id) params.set("assignee_id", String(query.assignee_id));
  if (query.page) params.set("page", String(query.page));
  if (query.page_size) params.set("page_size", String(query.page_size));
  const qs = params.toString();
  return api.get<Paginated<Incident>>(`${BASE}/incidents${qs ? `?${qs}` : ""}`);
}

export async function getIncident(id: number): Promise<Incident> {
  return api.get<Incident>(`${BASE}/incidents/${id}`);
}

export async function createIncident(input: {
  title: string;
  severity: IncidentSeverity;
  note?: string;
}): Promise<Incident> {
  return api.post<Incident>(`${BASE}/incidents`, { ...input, alert_ids: [] });
}

export async function updateIncident(
  id: number,
  input: Partial<Pick<Incident, "title" | "severity">> & { assignee_id?: number | null },
): Promise<Incident> {
  return api.patch<Incident>(`${BASE}/incidents/${id}`, input);
}

export async function setIncidentStatus(id: number, status: IncidentStatus): Promise<Incident> {
  return api.patch<Incident>(`${BASE}/incidents/${id}/status`, { status });
}

export async function addTimelineEntry(
  id: number,
  input: { action: string; note?: string },
): Promise<Incident> {
  return api.post<Incident>(`${BASE}/incidents/${id}/timeline`, input);
}

export async function listActions(id: number): Promise<ResponseAction[]> {
  return api.get<ResponseAction[]>(`${BASE}/incidents/${id}/actions`);
}

export async function createAction(
  id: number,
  input: { action_type: ActionType; target_type: ActionTargetType; target_value: string },
): Promise<ResponseAction> {
  return api.post<ResponseAction>(`${BASE}/incidents/${id}/actions`, input);
}

export async function executeAction(incidentId: number, actionId: number): Promise<ResponseAction> {
  return api.postEmpty<ResponseAction>(
    `${BASE}/incidents/${incidentId}/actions/${actionId}/execute`,
  );
}

export async function listNotifications(
  query: {
    unread_only?: boolean;
    page?: number;
    page_size?: number;
  } = {},
): Promise<Paginated<Notification>> {
  const params = new URLSearchParams();
  if (query.unread_only) params.set("unread_only", "true");
  if (query.page) params.set("page", String(query.page));
  if (query.page_size) params.set("page_size", String(query.page_size));
  const qs = params.toString();
  return api.get<Paginated<Notification>>(`${BASE}/notifications${qs ? `?${qs}` : ""}`);
}

export async function unreadCount(): Promise<number> {
  return api.get<number>(`${BASE}/notifications/unread-count`);
}

export async function markNotificationRead(id: number): Promise<Notification> {
  return api.postEmpty<Notification>(`${BASE}/notifications/${id}/read`);
}

export async function markAllNotificationsRead(): Promise<number> {
  return api.postEmpty<number>(`${BASE}/notifications/read-all`);
}

export async function listSensors(
  query: { status?: SensorStatus; page?: number; page_size?: number } = {},
): Promise<Paginated<Sensor>> {
  const params = new URLSearchParams();
  if (query.status) params.set("status", query.status);
  if (query.page) params.set("page", String(query.page));
  if (query.page_size) params.set("page_size", String(query.page_size));
  const qs = params.toString();
  return api.get<Paginated<Sensor>>(`${BASE}/sensors${qs ? `?${qs}` : ""}`);
}

export async function getFleetSummary(): Promise<FleetSummary> {
  return api.get<FleetSummary>(`${BASE}/sensors/fleet`);
}

export interface SensorRegistration {
  sensor: Sensor;
  token: string;
}

export async function registerSensor(input: {
  name: string;
  hostname?: string;
  ip_address?: string;
  version?: string;
}): Promise<SensorRegistration> {
  return api.post<SensorRegistration>(`${BASE}/sensors`, input);
}

export async function updateSensor(
  id: number,
  input: {
    name?: string;
    hostname?: string;
    ip_address?: string;
    version?: string;
    enabled?: boolean;
  },
): Promise<Sensor> {
  return api.patch<Sensor>(`${BASE}/sensors/${id}`, input);
}

export async function rotateSensorToken(id: number): Promise<{ token: string }> {
  return api.postEmpty<{ token: string }>(`${BASE}/sensors/${id}/rotate-token`);
}

export async function deleteSensor(id: number): Promise<{ deleted: boolean }> {
  return api.del<{ deleted: boolean }>(`${BASE}/sensors/${id}`);
}

export interface PolicyInput {
  name: string;
  enabled?: boolean;
  conditions?: PolicyConditions;
  actions?: Array<{
    action_type: ActionType;
    target_type: ActionTargetType;
    target_value: string;
  }>;
  cooldown_seconds?: number;
}

export async function listPolicies(
  query: { enabled?: boolean; page?: number; page_size?: number } = {},
): Promise<Paginated<ResponsePolicy>> {
  const params = new URLSearchParams();
  if (query.enabled !== undefined) params.set("enabled", String(query.enabled));
  if (query.page) params.set("page", String(query.page));
  if (query.page_size) params.set("page_size", String(query.page_size));
  const qs = params.toString();
  return api.get<Paginated<ResponsePolicy>>(`${BASE}/policies${qs ? `?${qs}` : ""}`);
}

export async function getPolicy(id: number): Promise<ResponsePolicy> {
  return api.get<ResponsePolicy>(`${BASE}/policies/${id}`);
}

export async function createPolicy(input: PolicyInput): Promise<ResponsePolicy> {
  return api.post<ResponsePolicy>(`${BASE}/policies`, input);
}

export async function updatePolicy(
  id: number,
  input: Partial<PolicyInput>,
): Promise<ResponsePolicy> {
  return api.patch<ResponsePolicy>(`${BASE}/policies/${id}`, input);
}

export async function deletePolicy(id: number): Promise<void> {
  await api.del<{ deleted: boolean }>(`${BASE}/policies/${id}`);
}

export async function listConnectors(): Promise<ConnectorStatus[]> {
  return api.get<ConnectorStatus[]>(`${BASE}/system/connectors`);
}

export async function testConnector(name: string): Promise<Record<string, unknown>> {
  return api.postEmpty<Record<string, unknown>>(`${BASE}/system/connectors/${name}/test`);
}

export async function getSiemStatus(): Promise<SiemStatus> {
  return api.get<SiemStatus>(`${BASE}/system/siem/status`);
}

export async function testSiem(): Promise<Record<string, unknown>> {
  return api.postEmpty<Record<string, unknown>>(`${BASE}/system/siem/test`);
}

export async function exportSiem(): Promise<Record<string, unknown>> {
  return api.postEmpty<Record<string, unknown>>(`${BASE}/system/siem/export`);
}

export async function getMlStatus(): Promise<MlStatus> {
  return api.get<MlStatus>(`${BASE}/system/ml`);
}

export async function retrainMl(): Promise<Record<string, unknown>> {
  return api.postEmpty<Record<string, unknown>>(`${BASE}/system/ml/retrain`);
}

export async function getAutoencoderStatus(): Promise<AutoencoderStatus> {
  return api.get<AutoencoderStatus>(`${BASE}/system/ml/autoencoder`);
}

export async function retrainAutoencoder(): Promise<Record<string, unknown>> {
  return api.postEmpty<Record<string, unknown>>(`${BASE}/system/ml/autoencoder/retrain`);
}

export async function getYaraStatus(): Promise<YaraStatus> {
  return api.get<YaraStatus>(`${BASE}/system/detection/yara`);
}

export async function reloadYaraRules(): Promise<{
  rule_count: number;
  load_errors: Array<{ file: string; error: string }>;
}> {
  return api.postEmpty<{ rule_count: number; load_errors: Array<{ file: string; error: string }> }>(
    `${BASE}/system/detection/yara/reload`,
  );
}

export async function getUebaStatus(): Promise<UebaStatus> {
  return api.get<UebaStatus>(`${BASE}/system/detection/ueba`);
}

export async function retrainUeba(): Promise<Record<string, unknown>> {
  return api.postEmpty<Record<string, unknown>>(`${BASE}/system/detection/ueba/retrain`);
}

export async function getOidcConfig(): Promise<OidcConfig> {
  return api.get<OidcConfig>(`${BASE}/auth/oidc/config`);
}

export async function oidcAuthorize(): Promise<OidcAuthorize> {
  return api.get<OidcAuthorize>(`${BASE}/auth/oidc/authorize`);
}

export interface PacketQuery {
  src_ip?: string;
  dst_ip?: string;
  proto?: string;
  since?: string;
  until?: string;
  page?: number;
  page_size?: number;
}

export async function listPackets(query: PacketQuery = {}): Promise<Paginated<Packet>> {
  const params = new URLSearchParams();
  if (query.src_ip) params.set("src_ip", query.src_ip);
  if (query.dst_ip) params.set("dst_ip", query.dst_ip);
  if (query.proto) params.set("proto", query.proto);
  if (query.since) params.set("since", query.since);
  if (query.until) params.set("until", query.until);
  if (query.page) params.set("page", String(query.page));
  if (query.page_size) params.set("page_size", String(query.page_size));
  const qs = params.toString();
  return api.get<Paginated<Packet>>(`${BASE}/packets${qs ? `?${qs}` : ""}`);
}

export async function importPcap(file: File): Promise<PacketIngestSummary> {
  const form = new FormData();
  form.append("file", file);
  return api.upload<PacketIngestSummary>(`${BASE}/packets/import`, form);
}

export interface CompanyCreateInput {
  name: string;
  company_code?: string;
  industry?: string;
  contact_name?: string;
  contact_email: string;
  product: string;
  max_sensors?: number;
  notes?: string;
  username: string;
  password: string;
  role?: "admin" | "analyst" | "viewer";
}

export interface CompanyUpdateInput {
  name?: string;
  company_code?: string;
  industry?: string;
  contact_name?: string;
  contact_email?: string;
  product?: string;
  max_sensors?: number;
  notes?: string;
  role?: "admin" | "analyst" | "viewer";
  is_active?: boolean;
  password?: string;
}

export async function listCompanies(
  query: { search?: string; product?: string; page?: number; page_size?: number } = {},
): Promise<Paginated<Company>> {
  const params = new URLSearchParams();
  if (query.search) params.set("search", query.search);
  if (query.product) params.set("product", query.product);
  if (query.page) params.set("page", String(query.page));
  if (query.page_size) params.set("page_size", String(query.page_size));
  const qs = params.toString();
  return api.get<Paginated<Company>>(`${BASE}/companies${qs ? `?${qs}` : ""}`);
}

export async function createCompany(
  input: CompanyCreateInput,
): Promise<{ company: Company; user: User }> {
  return api.post<{ company: Company; user: User }>(`${BASE}/companies`, input);
}

export async function updateCompany(id: number, input: CompanyUpdateInput): Promise<Company> {
  return api.patch<Company>(`${BASE}/companies/${id}`, input);
}

export async function deleteCompany(id: number): Promise<{ deleted: boolean }> {
  return api.del<{ deleted: boolean }>(`${BASE}/companies/${id}`);
}

export const ACTION_STATUSES: ActionStatus[] = ["pending", "executing", "succeeded", "failed"];
