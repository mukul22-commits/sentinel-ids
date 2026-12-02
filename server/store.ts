import bcrypt from "bcryptjs";
import { hashSensorToken } from "./security.js";
import type {
  AlertRecord,
  CaptureRunRecord,
  CompanyRecord,
  IncidentRecord,
  IOCRecord,
  NotificationRecord,
  PacketRecord,
  ResponseActionRecord,
  ResponsePolicyRecord,
  RuleRecord,
  SensorRecord,
  SiemExportRunRecord,
  UebaProfile,
  UserRecord,
} from "./types.js";

const nowIso = () => new Date().toISOString();
const agoIso = (minutes: number) => new Date(Date.now() - minutes * 60_000).toISOString();

class Store {
  private nextIds = {
    user: 1,
    company: 1,
    incident: 1,
    action: 1,
    notification: 1,
    sensor: 1,
    policy: 1,
    packet: 1,
    alert: 1,
    rule: 1,
    ioc: 1,
    captureRun: 1,
    siemRun: 1,
  };

  users: UserRecord[] = [];
  companies: CompanyRecord[] = [];
  incidents: IncidentRecord[] = [];
  actions: ResponseActionRecord[] = [];
  notifications: NotificationRecord[] = [];
  sensors: SensorRecord[] = [];
  policies: ResponsePolicyRecord[] = [];
  packets: PacketRecord[] = [];
  alerts: AlertRecord[] = [];
  rules: RuleRecord[] = [];
  iocs: IOCRecord[] = [];
  captureRuns: CaptureRunRecord[] = [];
  siemRuns: SiemExportRunRecord[] = [];
  uebaProfiles: Record<string, UebaProfile> = {};
  uebaTrainedAt: string | null = null;
  systemStatsCache: { value: Record<string, unknown>; expiresAt: number } | null = null;

  constructor() {
    this.seed();
  }

  nextId(kind: keyof Store["nextIds"]): number {
    return this.nextIds[kind]++;
  }

  private seed(): void {
    // Seed primary administrator account
    const adminPassword = process.env.SEED_ADMIN_PASSWORD || "Mukulsharma2217#";
    const adminUser: UserRecord = {
      id: this.nextId("user"),
      email: "mr.m@sentinel-ids.local",
      username: "Mr.M",
      full_name: "Mr.M",
      role: "admin",
      is_active: true,
      company_id: null,
      company_name: "Sentinel HQ",
      product_tier: "Sentinel MSSP Platform",
      hashed_password: bcrypt.hashSync(adminPassword, 10),
      failed_login_attempts: 0,
      locked_until: null,
      last_login_at: null,
      created_at: agoIso(2880),
    };
    this.users.push(adminUser);
    this.seedNotificationsForUser(adminUser.id);

    // Seed sensors
    const s1: SensorRecord = {
      id: this.nextId("sensor"),
      name: "edge-gw-01",
      token_hash: hashSensorToken("seed-edge-gw-01"),
      hostname: "edge-gw-01.corp.local",
      ip_address: "10.10.0.1",
      version: "3.0.0",
      status: "online",
      enabled: true,
      config: {},
      last_seen_at: agoIso(1),
      created_at: agoIso(1440),
      updated_at: agoIso(1),
    };
    const s2: SensorRecord = {
      id: this.nextId("sensor"),
      name: "dmz-tap-02",
      token_hash: hashSensorToken("seed-dmz-tap-02"),
      hostname: "dmz-tap-02.corp.local",
      ip_address: "172.16.4.12",
      version: "3.0.0",
      status: "online",
      enabled: true,
      config: {},
      last_seen_at: agoIso(2),
      created_at: agoIso(1200),
      updated_at: agoIso(2),
    };
    const s3: SensorRecord = {
      id: this.nextId("sensor"),
      name: "branch-ap-03",
      token_hash: hashSensorToken("seed-branch-ap-03"),
      hostname: "branch-ap-03.corp.local",
      ip_address: "192.168.50.8",
      version: "2.9.4",
      status: "offline",
      enabled: true,
      config: {},
      last_seen_at: agoIso(95),
      created_at: agoIso(2880),
      updated_at: agoIso(95),
    };
    this.sensors.push(s1, s2, s3);

    // Seed signature rules
    this.rules.push(
      {
        id: this.nextId("rule"),
        name: "SYN scan to privileged ports",
        description: "Detects inbound TCP SYN probes targeting SSH/RDP/SMB ports",
        yaml_content:
          'name: "SYN scan to privileged ports"\nmatch:\n  proto: tcp\n  flags: S\n  dst_port: [22, 23, 445, 3389]\n',
        category: "scan",
        severity: "high",
        enabled: true,
        version: 1,
        created_at: agoIso(720),
        updated_at: agoIso(720),
      },
      {
        id: this.nextId("rule"),
        name: "Suspicious outbound C2 port",
        description: "Detects traffic to common reverse-shell and C2 listener ports",
        yaml_content:
          'name: "Suspicious outbound C2 port"\nmatch:\n  proto: tcp\n  dst_port: [4444, 6667, 1337, 31337]\n',
        category: "c2",
        severity: "critical",
        enabled: true,
        version: 1,
        created_at: agoIso(720),
        updated_at: agoIso(720),
      },
      {
        id: this.nextId("rule"),
        name: "Large ICMP tunnel payload",
        description: "Detects oversized ICMP echo packets indicative of tunneling",
        yaml_content:
          'name: "Large ICMP tunnel payload"\nmatch:\n  proto: icmp\n  length:\n    gt: 512\n',
        category: "exfiltration",
        severity: "medium",
        enabled: true,
        version: 1,
        created_at: agoIso(720),
        updated_at: agoIso(720),
      },
    );

    // Seed IOCs
    this.iocs.push(
      {
        id: this.nextId("ioc"),
        type: "ip",
        value: "185.220.101.45",
        source: "abuseipdb",
        confidence: 95,
        created_at: agoIso(600),
        updated_at: agoIso(600),
      },
      {
        id: this.nextId("ioc"),
        type: "ip",
        value: "45.155.205.91",
        source: "alienvault-otx",
        confidence: 88,
        created_at: agoIso(500),
        updated_at: agoIso(500),
      },
      {
        id: this.nextId("ioc"),
        type: "domain",
        value: "c2-update.bad-actor.example",
        source: "internal-ti",
        confidence: 92,
        created_at: agoIso(400),
        updated_at: agoIso(400),
      },
    );

    // Seed response policies
    this.policies.push(
      {
        id: this.nextId("policy"),
        name: "Block external C2 / high-risk scanners",
        enabled: true,
        conditions: {
          severity: ["high", "critical"],
          detectors: ["signature", "yara"],
          categories: ["c2", "webshell", "scan"],
          min_risk_score: 70,
        },
        actions: [{ action_type: "block", target_type: "ip", target_value: "$src_ip" }],
        cooldown_seconds: 3600,
        last_triggered_at: null,
        created_by: null,
        created_at: agoIso(600),
        updated_at: agoIso(600),
      },
      {
        id: this.nextId("policy"),
        name: "Notify SOC on behavioral UEBA anomalies",
        enabled: true,
        conditions: {
          severity: ["medium", "high", "critical"],
          detectors: ["ueba"],
          categories: [],
          min_risk_score: 50,
        },
        actions: [
          { action_type: "notify", target_type: "email", target_value: "soc-oncall@sentinel-ids.local" },
        ],
        cooldown_seconds: 1800,
        last_triggered_at: null,
        created_by: null,
        created_at: agoIso(500),
        updated_at: agoIso(500),
      },
    );

    // Seed 24 realistic packet records so Packets table and UEBA/ML have baseline flows
    const sampleFlows: Array<Omit<PacketRecord, "id" | "ts"> & { minutesAgo: number }> = [
      { src_ip: "185.220.101.45", src_port: 51822, dst_ip: "10.10.0.15", dst_port: 22, proto: "tcp", length: 64, flags: "S", payload_hash: null, raw_ref: "edge-gw-01", minutesAgo: 42 },
      { src_ip: "185.220.101.45", src_port: 51823, dst_ip: "10.10.0.15", dst_port: 445, proto: "tcp", length: 64, flags: "S", payload_hash: null, raw_ref: "edge-gw-01", minutesAgo: 41 },
      { src_ip: "10.10.0.42", src_port: 49210, dst_ip: "45.155.205.91", dst_port: 4444, proto: "tcp", length: 1280, flags: "PA", payload_hash: "a94a8fe5ccb19ba61c4c0873d391e987982fbbd3", raw_ref: "dmz-tap-02", minutesAgo: 35 },
      { src_ip: "10.10.0.18", src_port: 53112, dst_ip: "172.16.4.20", dst_port: 443, proto: "tcp", length: 512, flags: "PA", payload_hash: null, raw_ref: "dmz-tap-02", minutesAgo: 32 },
      { src_ip: "10.10.0.18", src_port: 53114, dst_ip: "172.16.4.20", dst_port: 443, proto: "tcp", length: 688, flags: "PA", payload_hash: null, raw_ref: "dmz-tap-02", minutesAgo: 31 },
      { src_ip: "10.10.0.25", src_port: 60120, dst_ip: "8.8.8.8", dst_port: 53, proto: "udp", length: 92, flags: null, payload_hash: null, raw_ref: "edge-gw-01", minutesAgo: 29 },
      { src_ip: "10.10.0.25", src_port: 60121, dst_ip: "8.8.8.8", dst_port: 53, proto: "udp", length: 104, flags: null, payload_hash: null, raw_ref: "edge-gw-01", minutesAgo: 28 },
      { src_ip: "10.10.0.31", src_port: 44100, dst_ip: "10.10.0.10", dst_port: 5432, proto: "tcp", length: 340, flags: "PA", payload_hash: null, raw_ref: "edge-gw-01", minutesAgo: 26 },
      { src_ip: "10.10.0.31", src_port: 44101, dst_ip: "10.10.0.10", dst_port: 5432, proto: "tcp", length: 410, flags: "PA", payload_hash: null, raw_ref: "edge-gw-01", minutesAgo: 25 },
      { src_ip: "172.16.4.8", src_port: null, dst_ip: "198.51.100.77", dst_port: null, proto: "icmp", length: 1024, flags: null, payload_hash: null, raw_ref: "dmz-tap-02", minutesAgo: 22 },
      { src_ip: "10.10.0.12", src_port: 39012, dst_ip: "10.10.0.5", dst_port: 80, proto: "tcp", length: 245, flags: "PA", payload_hash: null, raw_ref: "edge-gw-01", minutesAgo: 20 },
      { src_ip: "10.10.0.12", src_port: 39013, dst_ip: "10.10.0.5", dst_port: 80, proto: "tcp", length: 290, flags: "PA", payload_hash: null, raw_ref: "edge-gw-01", minutesAgo: 19 },
      { src_ip: "10.10.0.19", src_port: 51100, dst_ip: "172.16.4.25", dst_port: 443, proto: "tcp", length: 820, flags: "PA", payload_hash: null, raw_ref: "dmz-tap-02", minutesAgo: 17 },
      { src_ip: "10.10.0.19", src_port: 51101, dst_ip: "172.16.4.25", dst_port: 443, proto: "tcp", length: 790, flags: "PA", payload_hash: null, raw_ref: "dmz-tap-02", minutesAgo: 16 },
      { src_ip: "192.168.50.14", src_port: 58320, dst_ip: "10.10.0.22", dst_port: 3389, proto: "tcp", length: 74, flags: "S", payload_hash: null, raw_ref: "branch-ap-03", minutesAgo: 15 },
      { src_ip: "10.10.0.27", src_port: 41200, dst_ip: "1.1.1.1", dst_port: 53, proto: "udp", length: 88, flags: null, payload_hash: null, raw_ref: "edge-gw-01", minutesAgo: 14 },
      { src_ip: "10.10.0.27", src_port: 41202, dst_ip: "1.1.1.1", dst_port: 53, proto: "udp", length: 96, flags: null, payload_hash: null, raw_ref: "edge-gw-01", minutesAgo: 13 },
      { src_ip: "10.10.0.44", src_port: 52001, dst_ip: "172.16.4.30", dst_port: 8080, proto: "tcp", length: 615, flags: "PA", payload_hash: null, raw_ref: "dmz-tap-02", minutesAgo: 11 },
      { src_ip: "10.10.0.44", src_port: 52002, dst_ip: "172.16.4.30", dst_port: 8080, proto: "tcp", length: 580, flags: "PA", payload_hash: null, raw_ref: "dmz-tap-02", minutesAgo: 10 },
      { src_ip: "10.10.0.15", src_port: 22, dst_ip: "10.10.0.9", dst_port: 55102, proto: "tcp", length: 180, flags: "PA", payload_hash: null, raw_ref: "edge-gw-01", minutesAgo: 8 },
      { src_ip: "10.10.0.60", src_port: 47221, dst_ip: "172.16.4.40", dst_port: 443, proto: "tcp", length: 1120, flags: "PA", payload_hash: null, raw_ref: "dmz-tap-02", minutesAgo: 6 },
      { src_ip: "10.10.0.60", src_port: 47222, dst_ip: "172.16.4.40", dst_port: 443, proto: "tcp", length: 940, flags: "PA", payload_hash: null, raw_ref: "dmz-tap-02", minutesAgo: 5 },
      { src_ip: "10.10.0.51", src_port: 62010, dst_ip: "10.10.0.8", dst_port: 123, proto: "udp", length: 76, flags: null, payload_hash: null, raw_ref: "edge-gw-01", minutesAgo: 3 },
      { src_ip: "10.10.0.51", src_port: 62011, dst_ip: "10.10.0.8", dst_port: 123, proto: "udp", length: 76, flags: null, payload_hash: null, raw_ref: "edge-gw-01", minutesAgo: 2 },
    ];

    for (const f of sampleFlows) {
      this.packets.push({
        id: this.nextId("packet"),
        src_ip: f.src_ip,
        src_port: f.src_port,
        dst_ip: f.dst_ip,
        dst_port: f.dst_port,
        proto: f.proto,
        length: f.length,
        flags: f.flags,
        payload_hash: f.payload_hash,
        raw_ref: f.raw_ref,
        ts: agoIso(f.minutesAgo),
      });
    }

    // Seed alerts
    const a1: AlertRecord = {
      id: this.nextId("alert"),
      title: "Outbound C2 beacon to known malicious host",
      rule_id: 2,
      detector: "signature",
      severity: "critical",
      status: "open",
      category: "c2",
      src_ip: "10.10.0.42",
      src_port: 49210,
      dst_ip: "45.155.205.91",
      dst_port: 4444,
      risk_score: 96,
      sensor_id: s2.id,
      siem_exported_at: null,
      details: { proto: "tcp", length: 1280, flags: "PA", ioc_match: "45.155.205.91" },
      created_at: agoIso(35),
    };
    const a2: AlertRecord = {
      id: this.nextId("alert"),
      title: "SYN scan to privileged ports",
      rule_id: 1,
      detector: "signature",
      severity: "high",
      status: "in_progress",
      category: "scan",
      src_ip: "185.220.101.45",
      src_port: 51822,
      dst_ip: "10.10.0.15",
      dst_port: 22,
      risk_score: 82,
      sensor_id: s1.id,
      siem_exported_at: null,
      details: { proto: "tcp", length: 64, flags: "S" },
      created_at: agoIso(42),
    };
    const a3: AlertRecord = {
      id: this.nextId("alert"),
      title: "Large ICMP tunnel payload",
      rule_id: 3,
      detector: "signature",
      severity: "medium",
      status: "resolved",
      category: "exfiltration",
      src_ip: "172.16.4.8",
      src_port: null,
      dst_ip: "198.51.100.77",
      dst_port: null,
      risk_score: 58,
      sensor_id: s2.id,
      siem_exported_at: null,
      details: { proto: "icmp", length: 1024 },
      created_at: agoIso(22),
    };
    this.alerts.push(a1, a2, a3);

    // Seed incidents
    const inc1: IncidentRecord = {
      id: this.nextId("incident"),
      title: "Suspected C2 callback from workstation 10.10.0.42",
      severity: "critical",
      status: "open",
      assignee_id: null,
      alert_ids: [a1.id],
      timeline: [
        {
          ts: agoIso(35),
          actor: "sentinel-engine",
          action: "created",
          note: "Correlated signature alert + IOC match on 45.155.205.91:4444",
          details: { severity: "critical", alert_ids: [a1.id] },
        },
      ],
      created_at: agoIso(35),
      updated_at: agoIso(35),
    };
    const inc2: IncidentRecord = {
      id: this.nextId("incident"),
      title: "External SSH/SMB port sweep from 185.220.101.45",
      severity: "high",
      status: "in_progress",
      assignee_id: null,
      alert_ids: [a2.id],
      timeline: [
        {
          ts: agoIso(42),
          actor: "sentinel-engine",
          action: "created",
          note: "SYN probes targeting ports 22 and 445 on edge-gw-01",
          details: { severity: "high", alert_ids: [a2.id] },
        },
        {
          ts: agoIso(30),
          actor: "automation",
          action: "action_executed",
          note: "Queued firewall block for 185.220.101.45",
          details: { action_type: "block", target: "ip:185.220.101.45", status: "succeeded" },
        },
      ],
      created_at: agoIso(42),
      updated_at: agoIso(30),
    };
    const inc3: IncidentRecord = {
      id: this.nextId("incident"),
      title: "Oversized ICMP echo traffic in DMZ segment",
      severity: "medium",
      status: "resolved",
      assignee_id: null,
      alert_ids: [a3.id],
      timeline: [
        {
          ts: agoIso(22),
          actor: "sentinel-engine",
          action: "created",
          note: "1024-byte ICMP payload flagged by signature rule #3",
          details: { severity: "medium", alert_ids: [a3.id] },
        },
        {
          ts: agoIso(12),
          actor: "soc-analyst",
          action: "status_changed",
          note: "Confirmed authorized diagnostic MTU test",
          details: { from: "open", to: "resolved" },
        },
      ],
      created_at: agoIso(22),
      updated_at: agoIso(12),
    };
    const inc4: IncidentRecord = {
      id: this.nextId("incident"),
      title: "Legacy RDP probe observed on branch sensor",
      severity: "low",
      status: "closed",
      assignee_id: null,
      alert_ids: [],
      timeline: [
        {
          ts: agoIso(180),
          actor: "sentinel-engine",
          action: "created",
          note: "Single TCP SYN to port 3389 from internal subnet",
          details: { severity: "low" },
        },
      ],
      created_at: agoIso(180),
      updated_at: agoIso(120),
    };
    this.incidents.push(inc1, inc2, inc3, inc4);

    // Seed response actions
    this.actions.push(
      {
        id: this.nextId("action"),
        incident_id: inc1.id,
        action_type: "quarantine",
        target_type: "host",
        target_value: "10.10.0.42",
        status: "pending",
        details: [],
        created_by: null,
        executed_at: null,
        created_at: agoIso(34),
      },
      {
        id: this.nextId("action"),
        incident_id: inc2.id,
        action_type: "block",
        target_type: "ip",
        target_value: "185.220.101.45",
        status: "succeeded",
        details: [
          { connector: "log_plan", kind: "log" },
          { step: "validate_target", target: "ip:185.220.101.45", result: "ok" },
          { step: "apply_firewall_deny", target: "ip:185.220.101.45", result: "applied" },
          { step: "verify_block", target: "ip:185.220.101.45", result: "verified" },
        ],
        created_by: null,
        executed_at: agoIso(30),
        created_at: agoIso(31),
      },
    );

    // Seed capture runs
    this.captureRuns.push(
      {
        id: this.nextId("captureRun"),
        adapter: "suricata_eve",
        sensor_id: s1.id,
        status: "succeeded",
        packets_ingested: 14,
        alerts_generated: 1,
        error: null,
        started_at: agoIso(10),
        finished_at: agoIso(10),
      },
      {
        id: this.nextId("captureRun"),
        adapter: "zeek_conn",
        sensor_id: s2.id,
        status: "succeeded",
        packets_ingested: 10,
        alerts_generated: 2,
        error: null,
        started_at: agoIso(5),
        finished_at: agoIso(5),
      },
    );
  }

  seedNotificationsForUser(userId: number): void {
    const existing = this.notifications.some((n) => n.user_id === userId);
    if (existing) return;
    this.notifications.push(
      {
        id: this.nextId("notification"),
        user_id: userId,
        incident_id: 1,
        title: "New critical incident",
        body: "Suspected C2 callback from workstation 10.10.0.42",
        severity: "critical",
        read: false,
        created_at: agoIso(35),
      },
      {
        id: this.nextId("notification"),
        user_id: userId,
        incident_id: 2,
        title: "New high incident",
        body: "External SSH/SMB port sweep from 185.220.101.45",
        severity: "high",
        read: false,
        created_at: agoIso(42),
      },
    );
  }
}

export const store = new Store();
export { nowIso };
