import fs from "node:fs";
import path from "node:path";
import { realtimeManager } from "./realtime.js";
import { nowIso, store } from "./store.js";
import type {
  ActionTargetType,
  ActionType,
  AlertRecord,
  IncidentRecord,
  IncidentSeverity,
  PacketRecord,
  ResponseActionRecord,
  UebaProfile,
} from "./types.js";

export interface YaraRuleMeta {
  file: string;
  name: string;
  severity: IncidentSeverity;
  category: string;
  description: string;
  strings: Array<{ id: string; text?: string; nocase?: boolean; hexPrefix?: Buffer }>;
  condition: "any" | "2_of" | "first";
}

export interface YaraLoadError {
  file: string;
  error: string;
}

const YARA_DIR = path.resolve(process.cwd(), "yara_rules");

export function loadYaraRules(): { rules: YaraRuleMeta[]; errors: YaraLoadError[] } {
  const rules: YaraRuleMeta[] = [];
  const errors: YaraLoadError[] = [];

  if (!fs.existsSync(YARA_DIR)) {
    return { rules, errors };
  }

  const files = fs
    .readdirSync(YARA_DIR)
    .filter((f) => f.endsWith(".yar") || f.endsWith(".yara"))
    .sort();

  for (const file of files) {
    try {
      const content = fs.readFileSync(path.join(YARA_DIR, file), "utf-8");
      const ruleBlocks = content.matchAll(/rule\s+([A-Za-z0-9_]+)(?:\s*:\s*[^\{]+)?\s*\{([\s\S]*?)\n\}/g);
      for (const match of ruleBlocks) {
        const name = match[1];
        const body = match[2];
        const sevMatch = body.match(/severity\s*=\s*"([^"]+)"/);
        const catMatch = body.match(/category\s*=\s*"([^"]+)"/);
        const descMatch = body.match(/description\s*=\s*"([^"]+)"/);
        const severity = (sevMatch?.[1] as IncidentSeverity) || "medium";
        const category = catMatch?.[1] || "yara_match";
        const description = descMatch?.[1] || name;

        const strings: YaraRuleMeta["strings"] = [];
        const strLines = body.matchAll(/\$([A-Za-z0-9_]+)\s*=\s*"([^"]+)"([^\n]*)/g);
        for (const s of strLines) {
          strings.push({
            id: s[1],
            text: s[2],
            nocase: s[3].includes("nocase"),
          });
        }
        const hexLines = body.matchAll(/\$([A-Za-z0-9_]+)\s*=\s*\{\s*([0-9A-Fa-f\s]+?)(?:\[[^\]]*\][\s\S]*?)?\}/g);
        for (const h of hexLines) {
          const hexStr = h[2].replace(/\s+/g, "");
          if (hexStr.length >= 2 && hexStr.length % 2 === 0) {
            strings.push({
              id: h[1],
              hexPrefix: Buffer.from(hexStr, "hex"),
            });
          }
        }

        let condition: YaraRuleMeta["condition"] = "any";
        if (/2\s+of\s+them/i.test(body)) condition = "2_of";
        else if (/any\s+of\s+them/i.test(body)) condition = "any";
        else condition = "first";

        rules.push({ file, name, severity, category, description, strings, condition });
      }
    } catch (err) {
      errors.push({ file, error: err instanceof Error ? err.message : String(err) });
    }
  }

  return { rules, errors };
}

export function planResponseAction(
  actionType: ActionType,
  targetType: ActionTargetType,
  targetValue: string,
): Record<string, unknown>[] {
  const target = `${targetType}:${targetValue}`;
  if (actionType === "block") {
    return [
      { connector: "log_plan", kind: "log" },
      { step: "validate_target", target, result: "ok" },
      { step: "apply_firewall_deny", target, result: "applied" },
      { step: "verify_block", target, result: "verified" },
    ];
  }
  if (actionType === "quarantine") {
    return [
      { connector: "log_plan", kind: "log" },
      { step: "validate_target", target, result: "ok" },
      { step: "isolate_host", target, result: "isolated" },
      { step: "verify_quarantine", target, result: "verified" },
    ];
  }
  if (actionType === "notify") {
    return [
      { connector: "log_plan", kind: "log" },
      { step: "resolve_recipients", target, result: "resolved" },
      { step: "send_alert_email", target, result: "sent" },
    ];
  }
  return [{ step: "unknown_action", target, result: "skipped" }];
}

export function executeActionInMemory(action: ResponseActionRecord): ResponseActionRecord {
  action.status = "succeeded";
  action.details = planResponseAction(action.action_type, action.target_type, action.target_value);
  action.executed_at = nowIso();
  return action;
}

const SEVERITY_SCORES: Record<IncidentSeverity, number> = {
  low: 25,
  medium: 50,
  high: 75,
  critical: 100,
};

function notifyAllUsers(incidentId: number | null, title: string, body: string, severity: string) {
  for (const user of store.users) {
    if (!user.is_active || (user.role !== "admin" && user.role !== "analyst")) continue;
    const notif = {
      id: store.nextId("notification"),
      user_id: user.id,
      incident_id: incidentId,
      title,
      body,
      severity,
      read: false,
      created_at: nowIso(),
    };
    store.notifications.unshift(notif);
    realtimeManager.sendToUser(user.id, { type: "notification.created", payload: notif });
  }
}

function matchSignatureRule(rule: { yaml_content: string }, pkt: PacketRecord): boolean {
  const y = rule.yaml_content;
  const protoMatch = y.match(/proto:\s*(\w+)/);
  if (protoMatch && pkt.proto.toLowerCase() !== protoMatch[1].toLowerCase()) {
    return false;
  }
  const flagsMatch = y.match(/flags:\s*([A-Z]+)/);
  if (flagsMatch && (!pkt.flags || !pkt.flags.includes(flagsMatch[1]))) {
    return false;
  }
  const portListMatch = y.match(/dst_port:\s*\[([^\]]+)\]/);
  if (portListMatch) {
    const ports = portListMatch[1].split(",").map((s) => Number(s.trim()));
    if (pkt.dst_port === null || !ports.includes(pkt.dst_port)) {
      return false;
    }
  }
  const gtMatch = y.match(/length:\s*\n\s*gt:\s*(\d+)/);
  if (gtMatch && pkt.length <= Number(gtMatch[1])) {
    return false;
  }
  return true;
}

export function runDetectionOnPackets(packets: PacketRecord[], sensorId: number | null = null): AlertRecord[] {
  const created: AlertRecord[] = [];
  const { rules: yaraRules } = loadYaraRules();
  const iocIps = new Map(store.iocs.filter((i) => i.type === "ip").map((i) => [i.value, i]));
  const seenKeys = new Set<string>();

  for (const pkt of packets) {
    // 1. Signature rules
    for (const rule of store.rules) {
      if (!rule.enabled) continue;
      if (matchSignatureRule(rule, pkt)) {
        const key = `sig:${rule.id}:${pkt.src_ip}:${pkt.dst_ip}:${pkt.dst_port}`;
        if (seenKeys.has(key)) continue;
        seenKeys.add(key);
        const alert: AlertRecord = {
          id: store.nextId("alert"),
          title: rule.name,
          rule_id: rule.id,
          detector: "signature",
          severity: rule.severity,
          status: "open",
          category: rule.category,
          src_ip: pkt.src_ip,
          src_port: pkt.src_port,
          dst_ip: pkt.dst_ip,
          dst_port: pkt.dst_port,
          risk_score: SEVERITY_SCORES[rule.severity],
          sensor_id: sensorId,
          siem_exported_at: null,
          details: { proto: pkt.proto, length: pkt.length, flags: pkt.flags, rule_version: rule.version },
          created_at: nowIso(),
        };
        store.alerts.unshift(alert);
        created.push(alert);
      }
    }

    // 2. IOC IP matches
    const matchedIoc = iocIps.get(pkt.src_ip) || iocIps.get(pkt.dst_ip);
    if (matchedIoc) {
      const key = `ioc:${matchedIoc.id}:${pkt.src_ip}:${pkt.dst_ip}`;
      if (!seenKeys.has(key)) {
        seenKeys.add(key);
        const alert: AlertRecord = {
          id: store.nextId("alert"),
          title: `Threat intel IOC match (${matchedIoc.value})`,
          rule_id: null,
          detector: "ioc",
          severity: "high",
          status: "open",
          category: "threat_intel",
          src_ip: pkt.src_ip,
          src_port: pkt.src_port,
          dst_ip: pkt.dst_ip,
          dst_port: pkt.dst_port,
          risk_score: Math.max(75, matchedIoc.confidence),
          sensor_id: sensorId,
          siem_exported_at: null,
          details: { ioc_source: matchedIoc.source, confidence: matchedIoc.confidence },
          created_at: nowIso(),
        };
        store.alerts.unshift(alert);
        created.push(alert);
      }
    }

    // 3. YARA payload scanning
    if (pkt.payload_bytes && pkt.payload_bytes.length > 0) {
      const payloadText = pkt.payload_bytes.toString("utf-8");
      const payloadLower = payloadText.toLowerCase();
      for (const yrule of yaraRules) {
        let hits = 0;
        for (const s of yrule.strings) {
          if (s.text) {
            const matched = s.nocase ? payloadLower.includes(s.text.toLowerCase()) : payloadText.includes(s.text);
            if (matched) hits++;
          } else if (s.hexPrefix) {
            if (pkt.payload_bytes.includes(s.hexPrefix)) hits++;
          }
        }
        const triggered =
          (yrule.condition === "2_of" && hits >= 2) ||
          (yrule.condition === "any" && hits >= 1) ||
          (yrule.condition === "first" && hits >= 1);

        if (triggered) {
          const key = `yara:${yrule.name}:${pkt.src_ip}:${pkt.dst_ip}`;
          if (seenKeys.has(key)) continue;
          seenKeys.add(key);
          const alert: AlertRecord = {
            id: store.nextId("alert"),
            title: `YARA match: ${yrule.name}`,
            rule_id: null,
            detector: "yara",
            severity: yrule.severity,
            status: "open",
            category: yrule.category,
            src_ip: pkt.src_ip,
            src_port: pkt.src_port,
            dst_ip: pkt.dst_ip,
            dst_port: pkt.dst_port,
            risk_score: SEVERITY_SCORES[yrule.severity],
            sensor_id: sensorId,
            siem_exported_at: null,
            details: { yara_rule: yrule.name, file: yrule.file, description: yrule.description },
            created_at: nowIso(),
          };
          store.alerts.unshift(alert);
          created.push(alert);
        }
      }
    }
  }

  // Trigger incident/notifications and automation policies for created alerts
  const urgent = created.filter((a) => a.severity === "high" || a.severity === "critical");
  if (urgent.length > 0) {
    const primary = urgent[0];
    const incident: IncidentRecord = {
      id: store.nextId("incident"),
      title: `${primary.title} (${primary.src_ip} -> ${primary.dst_ip})`,
      severity: primary.severity,
      status: "open",
      assignee_id: null,
      alert_ids: urgent.map((a) => a.id),
      timeline: [
        {
          ts: nowIso(),
          actor: "sentinel-engine",
          action: "created",
          note: `Auto-escalated from ${urgent.length} alert(s) during packet analysis`,
          details: { severity: primary.severity, alert_ids: urgent.map((a) => a.id) },
        },
      ],
      created_at: nowIso(),
      updated_at: nowIso(),
    };
    store.incidents.unshift(incident);
    realtimeManager.broadcast({ type: "incident.created", payload: incident });
    notifyAllUsers(incident.id, `New ${incident.severity} incident`, incident.title, incident.severity);

    // Evaluate enabled response policies
    const nowMs = Date.now();
    for (const policy of store.policies) {
      if (!policy.enabled) continue;
      if (policy.last_triggered_at && nowMs - policy.last_triggered_at < policy.cooldown_seconds * 1000) {
        continue;
      }
      const c = policy.conditions;
      const sevOk = c.severity.length === 0 || c.severity.includes(primary.severity);
      const detOk = c.detectors.length === 0 || c.detectors.includes(primary.detector);
      const catOk = c.categories.length === 0 || c.categories.includes(primary.category);
      const scoreOk = primary.risk_score >= c.min_risk_score;
      if (sevOk && detOk && catOk && scoreOk) {
        policy.last_triggered_at = nowMs;
        for (const act of policy.actions) {
          const targetVal = act.target_value === "$src_ip" ? primary.src_ip : act.target_value;
          const actionRec: ResponseActionRecord = {
            id: store.nextId("action"),
            incident_id: incident.id,
            action_type: act.action_type,
            target_type: act.target_type,
            target_value: targetVal,
            status: "pending",
            details: [],
            created_by: null,
            executed_at: null,
            created_at: nowIso(),
          };
          executeActionInMemory(actionRec);
          store.actions.push(actionRec);
          incident.timeline.push({
            ts: nowIso(),
            actor: `policy:${policy.name}`,
            action: "action_executed",
            note: null,
            details: {
              action_type: actionRec.action_type,
              target: `${actionRec.target_type}:${actionRec.target_value}`,
              status: actionRec.status,
            },
          });
        }
        realtimeManager.broadcast({ type: "incident.updated", payload: incident });
      }
    }
  }

  return created;
}

export function trainUebaBaselines(packets: PacketRecord[]): Record<string, UebaProfile> {
  const byActor = new Map<string, PacketRecord[]>();
  for (const pkt of packets) {
    if (!pkt.src_ip) continue;
    const list = byActor.get(pkt.src_ip) ?? [];
    list.push(pkt);
    byActor.set(pkt.src_ip, list);
  }

  const profiles: Record<string, UebaProfile> = {};
  for (const [actor, group] of byActor.entries()) {
    const lengths = group.map((g) => g.length);
    const mean = lengths.reduce((a, b) => a + b, 0) / lengths.length;
    const variance = lengths.reduce((a, b) => a + (b - mean) ** 2, 0) / lengths.length;
    profiles[actor] = {
      samples: group.length,
      mean_length: Math.round(mean * 100) / 100,
      std_length: Math.round(Math.sqrt(variance) * 100) / 100,
      dst_ips: [...new Set(group.map((g) => g.dst_ip).filter(Boolean))],
      dst_ports: [...new Set(group.map((g) => (g.dst_port !== null ? String(g.dst_port) : "")).filter(Boolean))],
      protos: [...new Set(group.map((g) => g.proto).filter(Boolean))],
    };
  }
  return profiles;
}
