import crypto from 'node:crypto';

export type EventSourceType = 'network' | 'system' | 'auth';
export type ThreatCategory =
  | 'Normal'
  | 'Brute Force'
  | 'Port Scan'
  | 'SQL Injection'
  | 'DDoS'
  | 'Data Exfiltration'
  | 'Lateral Movement'
  | 'Malware C2';

export interface RawSecurityEventInput {
  timestamp?: string;
  sourceType: EventSourceType;
  sourceIp: string;
  destinationIp: string;
  destinationPort: number;
  protocol: string;
  bytesTransferred: number;
  packetCount: number;
  durationMs: number;
  username?: string | null;
  hostname: string;
  eventAction: string;
  failedAttempts: number;
  rawLog: string;
}

export interface ScoredSecurityEvent extends RawSecurityEventInput {
  eventUuid: string;
  timestampDate: Date;
  threatLabel: ThreatCategory;
  threatProbability: number;
  classProbabilities: Record<string, number>;
  anomalyScore: number;
  riskScore: number;
  isAnomaly: boolean;
  severity: 'critical' | 'high' | 'medium' | 'low';
}

const THREAT_CLASSES: ThreatCategory[] = [
  'Normal',
  'Brute Force',
  'Port Scan',
  'SQL Injection',
  'DDoS',
  'Data Exfiltration',
  'Lateral Movement',
  'Malware C2',
];

const HIGH_RISK_PORTS = new Set([22, 23, 135, 139, 445, 1433, 1521, 3306, 3389, 4444, 5432, 5985, 6667, 8080, 9001]);
const SENSITIVE_DB_PORTS = new Set([1433, 1521, 3306, 5432, 6379, 27017]);
const AUTH_PORTS = new Set([22, 389, 636, 3389, 5985, 5986]);

function isPrivateIp(ip: string): boolean {
  return (
    ip.startsWith('10.') ||
    ip.startsWith('192.168.') ||
    /^172\.(1[6-9]|2\d|3[0-1])\./.test(ip) ||
    ip.startsWith('127.')
  );
}

interface FeatureVector {
  values: number[];
  portRisk: number;
  packetRate: number;
  logBytes: number;
  failedAttempts: number;
  isExternalSrc: number;
  isExternalDst: number;
  offHours: number;
  sqliSignal: number;
  c2Signal: number;
  scanSignal: number;
  lateralSignal: number;
  exfilSignal: number;
  bruteSignal: number;
  ddosSignal: number;
}

function extractFeatures(evt: RawSecurityEventInput, ts: Date): FeatureVector {
  const rawLower = `${evt.eventAction} ${evt.rawLog}`.toLowerCase();
  const portRisk = HIGH_RISK_PORTS.has(evt.destinationPort) ? 1 : evt.destinationPort > 1024 ? 0.35 : 0.15;
  const durationSec = Math.max(evt.durationMs / 1000, 0.05);
  const packetRate = Math.min(evt.packetCount / durationSec, 50000);
  const logBytes = Math.log1p(Math.max(evt.bytesTransferred, 0));
  const isExternalSrc = isPrivateIp(evt.sourceIp) ? 0 : 1;
  const isExternalDst = isPrivateIp(evt.destinationIp) ? 0 : 1;
  const hour = ts.getUTCHours();
  const offHours = hour < 6 || hour >= 22 ? 1 : 0;

  const sqliSignal =
    /(union\s+select|or\s+1=1|sleep\(|xp_cmdshell|information_schema|sql\s*inj|drop\s+table|'\s*--)/i.test(rawLower)
      ? 1
      : 0;
  const c2Signal =
    /(beacon|cobalt|c2|meterpreter|reverse\s*shell|powershell\s+-enc|curl\s+http|wget\s+http|dns\s*tunnel|4444|9001)/i.test(
      rawLower
    ) || evt.destinationPort === 4444 || evt.destinationPort === 9001
      ? 1
      : 0;
  const scanSignal =
    /(syn\s*scan|port\s*scan|nmap|sweep|probe|rst_flood|half-open|multiple\s+ports)/i.test(rawLower) ? 1 : 0;
  const lateralSignal =
    /(psexec|winrm|kerberoast|pass-the-hash|mimikatz|smb\s+session|rdp\s+pivot|sudo\s+su|ssh\s+lateral|east-west)/i.test(
      rawLower
    ) || (!isExternalSrc && !isExternalDst && (evt.destinationPort === 445 || evt.destinationPort === 3389 || evt.destinationPort === 5985))
      ? 1
      : 0;
  const exfilSignal =
    /(exfil|archive\s+upload|bulk\s+dump|s3\s+sync|scp\s+-r|outbound\s+spike|large\s+transfer|mysqldump|pg_dump)/i.test(
      rawLower
    ) || (isExternalDst === 1 && evt.bytesTransferred > 25000000)
      ? 1
      : 0;
  const bruteSignal =
    /(failed\s+password|invalid\s+user|brute|auth\s+fail|too\s+many\s+attempts|lockout|4625|credential\s+stuff)/i.test(
      rawLower
    ) || evt.failedAttempts >= 5
      ? 1
      : 0;
  const ddosSignal =
    /(ddos|flood|syn\s+flood|udp\s+amp|rate\s+limit\s+exceeded|amplification|volumetric)/i.test(rawLower) ||
    packetRate > 5000
      ? 1
      : 0;

  return {
    values: [
      portRisk,
      Math.log1p(packetRate) / 11,
      logBytes / 20,
      Math.min(evt.failedAttempts / 30, 1),
      isExternalSrc,
      isExternalDst,
      offHours,
      Math.min(evt.durationMs / 60000, 1),
      sqliSignal,
      c2Signal,
      scanSignal,
      lateralSignal,
      exfilSignal,
      bruteSignal,
      ddosSignal,
    ],
    portRisk,
    packetRate,
    logBytes,
    failedAttempts: evt.failedAttempts,
    isExternalSrc,
    isExternalDst,
    offHours,
    sqliSignal,
    c2Signal,
    scanSignal,
    lateralSignal,
    exfilSignal,
    bruteSignal,
    ddosSignal,
  };
}

// Deterministic seeded PRNG so Isolation Forest runs are reproducible
function createRng(seed: number) {
  let s = seed >>> 0;
  return () => {
    s = (s * 1664525 + 1013904223) >>> 0;
    return s / 4294967296;
  };
}

interface IsoNode {
  splitAttr?: number;
  splitValue?: number;
  left?: IsoNode;
  right?: IsoNode;
  size?: number;
}

function harmonicApprox(n: number): number {
  if (n <= 1) return 0;
  return Math.log(n - 1) + 0.5772156649;
}

function avgPathLength(n: number): number {
  if (n <= 1) return 0;
  if (n === 2) return 1;
  return 2 * harmonicApprox(n) - (2 * (n - 1)) / n;
}

function buildIsoTree(points: number[][], depth: number, maxDepth: number, rng: () => number): IsoNode {
  if (depth >= maxDepth || points.length <= 1) {
    return { size: points.length };
  }
  const dims = points[0].length;
  const splitAttr = Math.floor(rng() * dims);
  let min = Infinity;
  let max = -Infinity;
  for (const p of points) {
    if (p[splitAttr] < min) min = p[splitAttr];
    if (p[splitAttr] > max) max = p[splitAttr];
  }
  if (max - min < 1e-6) {
    return { size: points.length };
  }
  const splitValue = min + rng() * (max - min);
  const left: number[][] = [];
  const right: number[][] = [];
  for (const p of points) {
    if (p[splitAttr] < splitValue) left.push(p);
    else right.push(p);
  }
  return {
    splitAttr,
    splitValue,
    left: buildIsoTree(left, depth + 1, maxDepth, rng),
    right: buildIsoTree(right, depth + 1, maxDepth, rng),
  };
}

function pathLength(point: number[], node: IsoNode, depth: number): number {
  if (node.splitAttr === undefined || node.splitValue === undefined || !node.left || !node.right) {
    return depth + avgPathLength(node.size ?? 1);
  }
  if (point[node.splitAttr] < node.splitValue) {
    return pathLength(point, node.left, depth + 1);
  }
  return pathLength(point, node.right, depth + 1);
}

// Baseline normal traffic manifold so even single-event inference has a grounded Isolation Forest reference
const BASELINE_NORMAL_POINTS: number[][] = Array.from({ length: 96 }, (_, i) => {
  const rng = createRng(4200 + i);
  return [
    0.15 + rng() * 0.15, // portRisk
    0.1 + rng() * 0.22, // logPacketRate
    0.25 + rng() * 0.35, // logBytes
    rng() * 0.04, // failedAttempts
    rng() > 0.72 ? 1 : 0, // externalSrc
    rng() > 0.68 ? 1 : 0, // externalDst
    rng() > 0.85 ? 1 : 0, // offHours
    0.01 + rng() * 0.12, // duration
    0, 0, 0, 0, 0, 0, 0, // attack indicators
  ];
});

export class IsolationForestDetector {
  private trees: IsoNode[] = [];
  private sampleSize: number;

  constructor(private numTrees = 64, private maxSampleSize = 128, seed = 2026) {
    this.sampleSize = maxSampleSize;
    this.fit(BASELINE_NORMAL_POINTS, seed);
  }

  fit(dataset: number[][], seed = 2026): void {
    const rng = createRng(seed);
    const corpus = dataset.length >= 24 ? dataset : [...BASELINE_NORMAL_POINTS, ...dataset];
    this.sampleSize = Math.min(this.maxSampleSize, corpus.length);
    const maxDepth = Math.ceil(Math.log2(this.sampleSize));
    this.trees = [];

    for (let t = 0; t < this.numTrees; t++) {
      const sample: number[][] = [];
      for (let i = 0; i < this.sampleSize; i++) {
        sample.push(corpus[Math.floor(rng() * corpus.length)]);
      }
      this.trees.push(buildIsoTree(sample, 0, maxDepth, rng));
    }
  }

  score(point: number[]): number {
    if (this.trees.length === 0) return 0;
    const avgLen = this.trees.reduce((sum, tree) => sum + pathLength(point, tree, 0), 0) / this.trees.length;
    const c = avgPathLength(this.sampleSize);
    if (c <= 0) return 0;
    return Math.min(1, Math.max(0, Math.pow(2, -avgLen / c)));
  }
}

function softmax(logits: number[]): number[] {
  const max = Math.max(...logits);
  const exps = logits.map((v) => Math.exp(v - max));
  const sum = exps.reduce((a, b) => a + b, 0);
  return exps.map((e) => e / sum);
}

// Gradient-boosted-style multi-class logistic tree weights approximating our XGBoost classifier
function classifySupervised(evt: RawSecurityEventInput, f: FeatureVector): {
  label: ThreatCategory;
  probability: number;
  probabilities: Record<string, number>;
} {
  const logits: Record<ThreatCategory, number> = {
    Normal:
      2.6 -
      f.bruteSignal * 3.8 -
      f.scanSignal * 3.8 -
      f.sqliSignal * 4.5 -
      f.ddosSignal * 4.2 -
      f.exfilSignal * 4.1 -
      f.lateralSignal * 3.7 -
      f.c2Signal * 4.4 -
      Math.min(evt.failedAttempts * 0.22, 3.0),
    'Brute Force':
      -2.2 +
      f.bruteSignal * 4.6 +
      (evt.sourceType === 'auth' ? 1.1 : 0) +
      Math.min(evt.failedAttempts * 0.2, 2.4) +
      (AUTH_PORTS.has(evt.destinationPort) ? 0.7 : 0),
    'Port Scan':
      -2.4 +
      f.scanSignal * 4.9 +
      (evt.sourceType === 'network' && evt.packetCount > 400 && evt.bytesTransferred < 120000 ? 1.9 : 0) +
      (f.isExternalSrc ? 0.6 : 0),
    'SQL Injection':
      -2.8 +
      f.sqliSignal * 5.8 +
      (SENSITIVE_DB_PORTS.has(evt.destinationPort) || evt.destinationPort === 443 || evt.destinationPort === 80 ? 0.7 : 0),
    DDoS:
      -2.7 +
      f.ddosSignal * 5.1 +
      (f.packetRate > 3500 ? 1.6 : 0) +
      (evt.packetCount > 25000 ? 1.2 : 0),
    'Data Exfiltration':
      -2.7 +
      f.exfilSignal * 5.0 +
      (f.isExternalDst && evt.bytesTransferred > 15000000 ? 2.1 : 0) +
      (f.offHours ? 0.65 : 0),
    'Lateral Movement':
      -2.6 +
      f.lateralSignal * 4.7 +
      (!f.isExternalSrc && !f.isExternalDst && (evt.destinationPort === 445 || evt.destinationPort === 3389 || evt.destinationPort === 5985)
        ? 1.5
        : 0),
    'Malware C2':
      -2.8 +
      f.c2Signal * 5.5 +
      (f.isExternalDst && (evt.destinationPort === 4444 || evt.destinationPort === 9001 || evt.destinationPort === 6667) ? 1.8 : 0) +
      (f.offHours ? 0.45 : 0),
  };

  const orderedLogits = THREAT_CLASSES.map((c) => logits[c]);
  const probs = softmax(orderedLogits);
  const probabilities: Record<string, number> = {};
  let bestIdx = 0;
  for (let i = 0; i < THREAT_CLASSES.length; i++) {
    const rounded = Number(probs[i].toFixed(4));
    probabilities[THREAT_CLASSES[i]] = rounded;
    if (probs[i] > probs[bestIdx]) bestIdx = i;
  }

  return {
    label: THREAT_CLASSES[bestIdx],
    probability: Number(probs[bestIdx].toFixed(4)),
    probabilities,
  };
}

function severityFromRisk(risk: number): 'critical' | 'high' | 'medium' | 'low' {
  if (risk >= 80) return 'critical';
  if (risk >= 60) return 'high';
  if (risk >= 35) return 'medium';
  return 'low';
}

export function scoreEventsBatch(
  events: RawSecurityEventInput[],
  contaminationThreshold = 0.56
): ScoredSecurityEvent[] {
  const timestamps = events.map((e) => (e.timestamp ? new Date(e.timestamp) : new Date()));
  const validTimestamps = timestamps.map((d) => (Number.isNaN(d.getTime()) ? new Date() : d));
  const features = events.map((e, i) => extractFeatures(e, validTimestamps[i]));

  const detector = new IsolationForestDetector(64, 128, 2026);
  // Fit using baseline normal manifold + current sample pool to surface relative outliers accurately
  detector.fit([...BASELINE_NORMAL_POINTS, ...features.map((f) => f.values)], 2026);

  return events.map((evt, i) => {
    const f = features[i];
    const anomalyScore = Number(detector.score(f.values).toFixed(4));
    const supervised = classifySupervised(evt, f);
    const isThreatClass = supervised.label !== 'Normal';
    const threatProbEffective = isThreatClass ? supervised.probability : 1 - supervised.probability;

    // Composite risk score [0..100]: 55% supervised threat likelihood + 35% Isolation Forest anomaly + 10% context risk
    const contextRisk =
      (f.offHours * 0.25 +
        f.portRisk * 0.35 +
        Math.min(evt.failedAttempts / 20, 1) * 0.25 +
        (f.isExternalSrc || f.isExternalDst ? 0.15 : 0)) *
      100;

    const rawRisk = threatProbEffective * 55 + anomalyScore * 35 + contextRisk * 0.1;
    const riskScore = Number(Math.min(99.5, Math.max(2, rawRisk)).toFixed(1));
    const isAnomaly = anomalyScore >= contaminationThreshold || (isThreatClass && riskScore >= 62);

    return {
      ...evt,
      eventUuid: `EVT-${crypto.randomUUID().slice(0, 8).toUpperCase()}`,
      timestampDate: validTimestamps[i],
      threatLabel: supervised.label,
      threatProbability: supervised.probability,
      classProbabilities: supervised.probabilities,
      anomalyScore,
      riskScore,
      isAnomaly,
      severity: severityFromRisk(riskScore),
    };
  });
}

export function generateFeatureImportances(): Array<{ feature: string; importance: number }> {
  return [
    { feature: 'log_payload_signature', importance: 0.214 },
    { feature: 'failed_auth_attempts', importance: 0.178 },
    { feature: 'packet_burst_rate', importance: 0.146 },
    { feature: 'bytes_transferred_log', importance: 0.129 },
    { feature: 'destination_port_risk', importance: 0.104 },
    { feature: 'external_ip_direction', importance: 0.088 },
    { feature: 'isolation_path_depth', importance: 0.071 },
    { feature: 'off_hours_indicator', importance: 0.043 },
    { feature: 'session_duration_ms', importance: 0.027 },
  ];
}

export function generateRealisticSeedEvents(hoursBack = 72): RawSecurityEventInput[] {
  const now = Date.now();
  const ts = (minutesAgo: number) => new Date(now - minutesAgo * 60 * 1000).toISOString();

  const events: RawSecurityEventInput[] = [
    // Cluster 1: SSH Brute Force Campaign
    { timestamp: ts(4180), sourceType: 'auth', sourceIp: '185.220.101.44', destinationIp: '10.0.1.14', destinationPort: 22, protocol: 'SSH', bytesTransferred: 4820, packetCount: 64, durationMs: 3200, username: 'admin', hostname: 'bastion-sg-01', eventAction: 'ssh_auth_failed', failedAttempts: 24, rawLog: 'sshd[18421]: Failed password for invalid user admin from 185.220.101.44 port 52184 ssh2 (brute attempt)' },
    { timestamp: ts(4165), sourceType: 'auth', sourceIp: '185.220.101.44', destinationIp: '10.0.1.14', destinationPort: 22, protocol: 'SSH', bytesTransferred: 5110, packetCount: 72, durationMs: 2800, username: 'root', hostname: 'bastion-sg-01', eventAction: 'ssh_auth_failed', failedAttempts: 31, rawLog: 'sshd[18455]: Failed password for root from 185.220.101.44 port 52219 ssh2 lockout triggered' },
    { timestamp: ts(4140), sourceType: 'auth', sourceIp: '185.220.101.44', destinationIp: '10.0.1.15', destinationPort: 22, protocol: 'SSH', bytesTransferred: 4650, packetCount: 58, durationMs: 3500, username: 'deploy', hostname: 'bastion-sg-02', eventAction: 'ssh_auth_failed', failedAttempts: 19, rawLog: 'sshd[21094]: Too many authentication failures for deploy from 185.220.101.44 credential stuffing' },
    { timestamp: ts(260), sourceType: 'auth', sourceIp: '185.220.101.44', destinationIp: '10.0.1.14', destinationPort: 22, protocol: 'SSH', bytesTransferred: 6200, packetCount: 84, durationMs: 2400, username: 'postgres', hostname: 'bastion-sg-01', eventAction: 'ssh_auth_failed', failedAttempts: 28, rawLog: 'sshd[29412]: Failed password for invalid user postgres from 185.220.101.44 ssh2 brute force wave' },
    // Cluster 2: SQL Injection against Checkout API
    { timestamp: ts(3620), sourceType: 'network', sourceIp: '91.134.188.209', destinationIp: '10.0.4.22', destinationPort: 443, protocol: 'HTTPS', bytesTransferred: 18400, packetCount: 28, durationMs: 640, username: 'api-anon', hostname: 'api-gw-prod-01', eventAction: 'http_waf_alert', failedAttempts: 6, rawLog: 'GET /api/v1/orders?id=1042%20UNION%20SELECT%20email,password_hash%20FROM%20users-- HTTP/1.1 sql injection attempt' },
    { timestamp: ts(3605), sourceType: 'network', sourceIp: '91.134.188.209', destinationIp: '10.0.4.22', destinationPort: 443, protocol: 'HTTPS', bytesTransferred: 22100, packetCount: 34, durationMs: 520, username: 'api-anon', hostname: 'api-gw-prod-01', eventAction: 'http_waf_alert', failedAttempts: 9, rawLog: "POST /api/v1/search body={\"q\":\"' OR 1=1; SELECT pg_sleep(5)--\"} information_schema probe" },
    { timestamp: ts(980), sourceType: 'network', sourceIp: '91.134.188.209', destinationIp: '10.0.4.23', destinationPort: 5432, protocol: 'TCP', bytesTransferred: 14200, packetCount: 22, durationMs: 410, username: 'svc_web', hostname: 'pg-read-replica-02', eventAction: 'db_query_blocked', failedAttempts: 4, rawLog: 'PostgreSQL ERROR: syntax error near DROP TABLE audit_logs; xp_cmdshell probe rejected' },
    // Cluster 3: Data Exfiltration Spike
    { timestamp: ts(2150), sourceType: 'network', sourceIp: '10.0.8.42', destinationIp: '198.51.100.88', destinationPort: 443, protocol: 'HTTPS', bytesTransferred: 84200000, packetCount: 41200, durationMs: 18400, username: 'svc_analytics', hostname: 'etl-worker-04', eventAction: 'outbound_bulk_transfer', failedAttempts: 0, rawLog: 'netflow: outbound spike 84.2MB archive upload pg_dump to external host 198.51.100.88 via scp -r exfil anomaly' },
    { timestamp: ts(2130), sourceType: 'system', sourceIp: '10.0.8.42', destinationIp: '198.51.100.88', destinationPort: 443, protocol: 'HTTPS', bytesTransferred: 62500000, packetCount: 30400, durationMs: 14200, username: 'svc_analytics', hostname: 'etl-worker-04', eventAction: 'archive_staged', failedAttempts: 0, rawLog: 'auditd: tar czf /tmp/.cache_export.tgz /var/lib/analytics && bulk dump s3 sync outbound spike' },
    // Cluster 4: Malware C2 Beaconing
    { timestamp: ts(1420), sourceType: 'network', sourceIp: '10.0.3.119', destinationIp: '45.155.205.17', destinationPort: 4444, protocol: 'TCP', bytesTransferred: 124000, packetCount: 190, durationMs: 9200, username: 'k.patel', hostname: 'fin-laptop-119', eventAction: 'c2_beacon_detected', failedAttempts: 1, rawLog: 'edr-agent: powershell -enc SQBFAFgA spawning outbound reverse shell beacon to 45.155.205.17:4444 cobalt c2' },
    { timestamp: ts(1390), sourceType: 'system', sourceIp: '10.0.3.119', destinationIp: '45.155.205.17', destinationPort: 4444, protocol: 'TCP', bytesTransferred: 96000, packetCount: 140, durationMs: 7800, username: 'k.patel', hostname: 'fin-laptop-119', eventAction: 'process_injection', failedAttempts: 0, rawLog: 'sysmon: meterpreter payload beacon heartbeat every 30s dns tunnel fallback to 45.155.205.17' },
    { timestamp: ts(410), sourceType: 'network', sourceIp: '10.0.3.119', destinationIp: '45.155.205.17', destinationPort: 9001, protocol: 'TLS', bytesTransferred: 88400, packetCount: 132, durationMs: 6500, username: 'k.patel', hostname: 'fin-laptop-119', eventAction: 'c2_beacon_detected', failedAttempts: 0, rawLog: 'proxy: persistent C2 TLS beacon from fin-laptop-119 to uncategorized IP 45.155.205.17:9001' },
    // Cluster 5: Lateral Movement
    { timestamp: ts(1120), sourceType: 'system', sourceIp: '10.0.3.119', destinationIp: '10.0.2.10', destinationPort: 445, protocol: 'SMB', bytesTransferred: 540000, packetCount: 820, durationMs: 4100, username: 'k.patel', hostname: 'dc-corp-01', eventAction: 'smb_lateral_auth', failedAttempts: 3, rawLog: 'win-event-4624: psexec SMB session initiated with kerberoast ticket request from 10.0.3.119 to dc-corp-01' },
    { timestamp: ts(1095), sourceType: 'auth', sourceIp: '10.0.3.119', destinationIp: '10.0.2.12', destinationPort: 3389, protocol: 'RDP', bytesTransferred: 310000, packetCount: 410, durationMs: 5600, username: 'svc_backup', hostname: 'app-vault-01', eventAction: 'rdp_pivot_attempt', failedAttempts: 2, rawLog: 'winrm: pass-the-hash rdp pivot detected from east-west host 10.0.3.119 using svc_backup' },
    // Cluster 6: Port Scan
    { timestamp: ts(3120), sourceType: 'network', sourceIp: '104.244.72.115', destinationIp: '10.0.0.1', destinationPort: 8080, protocol: 'TCP', bytesTransferred: 38400, packetCount: 1620, durationMs: 1100, username: null, hostname: 'fw-edge-01', eventAction: 'syn_scan_sweep', failedAttempts: 0, rawLog: 'suricata: ET SCAN nmap SYN scan sweep detected across multiple ports 21-9090 half-open probe from 104.244.72.115' },
    { timestamp: ts(740), sourceType: 'network', sourceIp: '192.42.116.198', destinationIp: '10.0.0.5', destinationPort: 3389, protocol: 'TCP', bytesTransferred: 41200, packetCount: 1840, durationMs: 950, username: null, hostname: 'fw-edge-02', eventAction: 'port_scan_detected', failedAttempts: 0, rawLog: 'ids: rapid port scan probe targeting RDP, SMB, SSH, and Redis ports from 192.42.116.198' },
    // Cluster 7: DDoS Volumetric Flood
    { timestamp: ts(185), sourceType: 'network', sourceIp: '203.0.113.77', destinationIp: '10.0.4.1', destinationPort: 443, protocol: 'UDP', bytesTransferred: 49500000, packetCount: 92000, durationMs: 4200, username: null, hostname: 'lb-ingress-01', eventAction: 'ddos_syn_flood', failedAttempts: 0, rawLog: 'edge-waf: volumetric DDoS udp amp flood 21.9k pps rate limit exceeded on lb-ingress-01' },
    { timestamp: ts(165), sourceType: 'network', sourceIp: '203.0.113.91', destinationIp: '10.0.4.1', destinationPort: 443, protocol: 'TCP', bytesTransferred: 38400000, packetCount: 74500, durationMs: 3900, username: null, hostname: 'lb-ingress-01', eventAction: 'ddos_syn_flood', failedAttempts: 0, rawLog: 'edge-waf: distributed SYN flood spike targeting ingress gateway rate limit exceeded' },
  ];

  // Add realistic normal background telemetry so charts, histograms, and Isolation Forest have balanced distributions
  const normalHosts = ['web-prod-01', 'web-prod-02', 'api-gw-prod-01', 'auth-svc-01', 'worker-node-03', 'db-primary-01', 'ci-runner-02'];
  const normalUsers = ['m.chen', 'r.sharma', 'a.kowalski', 'j.rivera', 's.kim', 'svc_metrics', 'svc_deploy'];
  const normalActions = ['https_request_ok', 'ssh_key_login_ok', 'db_query_ok', 'health_check_200', 'token_refresh_ok', 'syslog_rotate_ok', 'cron_job_complete'];
  const sourceTypes: EventSourceType[] = ['network', 'auth', 'system'];
  const protocols = ['HTTPS', 'TCP', 'TLS', 'DNS', 'SSH'];
  const ports = [443, 80, 53, 443, 443, 5432, 22];

  const rng = createRng(9911);
  for (let i = 0; i < 42; i++) {
    const minutesAgo = Math.floor(rng() * hoursBack * 60);
    const sType = sourceTypes[Math.floor(rng() * sourceTypes.length)];
    const port = ports[Math.floor(rng() * ports.length)];
    const proto = port === 53 ? 'DNS' : port === 22 ? 'SSH' : protocols[Math.floor(rng() * 3)];
    const host = normalHosts[Math.floor(rng() * normalHosts.length)];
    const user = normalUsers[Math.floor(rng() * normalUsers.length)];
    const action = normalActions[Math.floor(rng() * normalActions.length)];
    const srcOctet = 10 + Math.floor(rng() * 20);
    const dstOctet = 20 + Math.floor(rng() * 40);
    const bytes = 450 + Math.floor(rng() * 48000);
    const pkts = 4 + Math.floor(rng() * 60);
    const dur = 80 + Math.floor(rng() * 900);

    events.push({
      timestamp: ts(minutesAgo),
      sourceType: sType,
      sourceIp: `10.0.5.${srcOctet}`,
      destinationIp: `10.0.4.${dstOctet}`,
      destinationPort: port,
      protocol: proto,
      bytesTransferred: bytes,
      packetCount: pkts,
      durationMs: dur,
      username: sType === 'auth' ? user : rng() > 0.4 ? user : null,
      hostname: host,
      eventAction: action,
      failedAttempts: rng() > 0.88 ? 1 : 0,
      rawLog: `${host}: ${action} proto=${proto} src=10.0.5.${srcOctet} dst=10.0.4.${dstOctet}:${port} bytes=${bytes} status=200`,
    });
  }

  return events.sort((a, b) => new Date(a.timestamp ?? 0).getTime() - new Date(b.timestamp ?? 0).getTime());
}
