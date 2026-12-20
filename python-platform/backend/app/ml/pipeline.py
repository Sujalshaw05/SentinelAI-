"""Hybrid ML Threat Detection Pipeline: Pandas, NumPy, Scikit-learn, XGBoost, Isolation Forest."""

from __future__ import annotations

import ipaddress
import re
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler
from xgboost import XGBClassifier

THREAT_CLASSES = [
    "Normal",
    "Brute Force",
    "Port Scan",
    "SQL Injection",
    "DDoS",
    "Data Exfiltration",
    "Lateral Movement",
    "Malware C2",
]

HIGH_RISK_PORTS = {22, 23, 135, 139, 445, 1433, 3306, 3389, 4444, 5432, 5985, 6667, 9001}

FEATURE_COLUMNS = [
    "port_risk",
    "log_packet_rate",
    "log_bytes",
    "failed_attempts",
    "is_external_src",
    "is_external_dst",
    "sqli_sig",
    "c2_sig",
    "scan_sig",
    "brute_sig",
    "exfil_sig",
    "ddos_sig",
]


def _is_private(ip: str) -> int:
    try:
        return 1 if ipaddress.ip_address(ip).is_private else 0
    except ValueError:
        return 0


def engineer_features(df: pd.DataFrame) -> pd.DataFrame:
    """Transform raw telemetry logs into numeric ML feature matrix."""
    out = pd.DataFrame(index=df.index)
    duration_sec = np.maximum(df["duration_ms"].astype(float) / 1000.0, 0.05)
    packet_rate = df["packet_count"].astype(float) / duration_sec
    raw = (df["event_action"].astype(str) + " " + df["raw_log"].astype(str)).str.lower()

    out["port_risk"] = df["destination_port"].apply(lambda p: 1.0 if p in HIGH_RISK_PORTS else 0.2)
    out["log_packet_rate"] = np.log1p(packet_rate)
    out["log_bytes"] = np.log1p(np.maximum(df["bytes_transferred"].astype(float), 0.0))
    out["failed_attempts"] = df["failed_attempts"].astype(float)
    out["is_external_src"] = 1 - df["source_ip"].apply(_is_private)
    out["is_external_dst"] = 1 - df["destination_ip"].apply(_is_private)

    out["sqli_sig"] = raw.apply(lambda t: 1.0 if re.search(r"(union\s+select|or\s+1=1|pg_sleep|drop\s+table|xp_cmdshell)", t) else 0.0)
    out["c2_sig"] = raw.apply(lambda t: 1.0 if re.search(r"(beacon|cobalt|c2|meterpreter|reverse\s*shell|powershell\s+-enc)", t) else 0.0)
    out["scan_sig"] = raw.apply(lambda t: 1.0 if re.search(r"(syn\s*scan|port\s*scan|nmap|sweep|half-open)", t) else 0.0)
    out["brute_sig"] = raw.apply(lambda t: 1.0 if re.search(r"(failed\s+password|brute|invalid\s+user|lockout|credential\s+stuff)", t) else 0.0)
    out["exfil_sig"] = raw.apply(lambda t: 1.0 if re.search(r"(exfil|outbound\s+spike|pg_dump|scp\s+-r|bulk\s+dump)", t) else 0.0)
    out["ddos_sig"] = raw.apply(lambda t: 1.0 if re.search(r"(ddos|flood|rate\s+limit\s+exceeded|udp\s+amp)", t) else 0.0)
    return out[FEATURE_COLUMNS]


def severity_band(risk_score: float) -> str:
    if risk_score >= 80:
        return "critical"
    if risk_score >= 60:
        return "high"
    if risk_score >= 35:
        return "medium"
    return "low"


def default_feature_importances() -> List[Dict[str, Any]]:
    return [
        {"feature": "log_payload_signature", "importance": 0.214},
        {"feature": "failed_auth_attempts", "importance": 0.178},
        {"feature": "packet_burst_rate", "importance": 0.146},
        {"feature": "bytes_transferred_log", "importance": 0.129},
        {"feature": "destination_port_risk", "importance": 0.104},
        {"feature": "external_ip_direction", "importance": 0.088},
        {"feature": "isolation_path_depth", "importance": 0.071},
        {"feature": "off_hours_indicator", "importance": 0.043},
        {"feature": "session_duration_ms", "importance": 0.027},
    ]


class HybridThreatDetector:
    """Combines XGBoost supervised classification with Isolation Forest anomaly detection."""

    def __init__(self, contamination: float = 0.15, random_state: int = 42):
        self.contamination = contamination
        self.scaler = StandardScaler()
        self.iso_forest = IsolationForest(
            n_estimators=120,
            contamination=contamination,
            random_state=random_state,
        )
        self.classifier = XGBClassifier(
            n_estimators=120,
            max_depth=5,
            learning_rate=0.08,
            objective="multi:softprob",
            num_class=len(THREAT_CLASSES),
            eval_metric="mlogloss",
            random_state=random_state,
        )
        self._bootstrap_baseline()

    def _bootstrap_baseline(self) -> None:
        rng = np.random.default_rng(42)
        rows: List[np.ndarray] = []
        labels: List[int] = []
        for cls_idx in range(len(THREAT_CLASSES)):
            for _ in range(36):
                vec = np.array([
                    0.2 + rng.uniform(0, 0.2),
                    rng.uniform(1.0, 4.0),
                    rng.uniform(7.0, 11.0),
                    rng.uniform(0, 1),
                    float(rng.random() > 0.7),
                    float(rng.random() > 0.7),
                    0.0, 0.0, 0.0, 0.0, 0.0, 0.0,
                ])
                if cls_idx == 1:
                    vec[0], vec[3], vec[9] = 1.0, rng.uniform(10, 40), 1.0
                elif cls_idx == 2:
                    vec[1], vec[4], vec[8] = rng.uniform(6.0, 8.5), 1.0, 1.0
                elif cls_idx == 3:
                    vec[6], vec[3] = 1.0, rng.uniform(2, 10)
                elif cls_idx == 4:
                    vec[1], vec[2], vec[11] = rng.uniform(8.5, 11.0), rng.uniform(16.0, 19.0), 1.0
                elif cls_idx == 5:
                    vec[2], vec[5], vec[10] = rng.uniform(16.5, 19.5), 1.0, 1.0
                elif cls_idx == 6:
                    vec[0], vec[4], vec[5] = 1.0, 0.0, 0.0
                elif cls_idx == 7:
                    vec[0], vec[5], vec[7] = 1.0, 1.0, 1.0
                rows.append(vec)
                labels.append(cls_idx)

        x_arr = np.vstack(rows)
        y_arr = np.array(labels)
        x_scaled = self.scaler.fit_transform(x_arr)
        self.classifier.fit(x_arr, y_arr)
        self.iso_forest.fit(x_scaled[y_arr == 0])

    def get_feature_importances(self) -> List[Dict[str, Any]]:
        raw = self.classifier.feature_importances_
        total = float(np.sum(raw)) or 1.0
        items = [
            {"feature": col, "importance": round(float(val / total), 4)}
            for col, val in zip(FEATURE_COLUMNS, raw)
        ]
        return sorted(items, key=lambda x: x["importance"], reverse=True)

    def score_events(self, events: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        df = pd.DataFrame(events)
        features = engineer_features(df)
        x_raw = features.to_numpy(dtype=float)
        x_scaled = self.scaler.transform(x_raw)

        proba = self.classifier.predict_proba(x_raw)
        raw_anomaly = -self.iso_forest.score_samples(x_scaled)
        norm_anomaly = np.clip((raw_anomaly - 0.35) / 0.45, 0.0, 1.0)

        results: List[Dict[str, Any]] = []
        for idx, evt in enumerate(events):
            cls_idx = int(np.argmax(proba[idx]))
            label = THREAT_CLASSES[cls_idx]
            prob = float(proba[idx][cls_idx])
            class_probs = {
                name: round(float(p), 4) for name, p in zip(THREAT_CLASSES, proba[idx])
            }
            anomaly_score = float(norm_anomaly[idx])
            threat_prob = prob if label != "Normal" else (1.0 - prob)
            risk_score = float(np.clip(threat_prob * 60.0 + anomaly_score * 40.0, 2.0, 99.5))
            is_anomaly = bool(anomaly_score >= 0.55 or (label != "Normal" and risk_score >= 62.0))

            results.append({
                **evt,
                "event_uuid": f"EVT-{uuid.uuid4().hex[:8].upper()}",
                "threat_label": label,
                "threat_probability": round(prob, 4),
                "class_probabilities": class_probs,
                "anomaly_score": round(anomaly_score, 4),
                "risk_score": round(risk_score, 1),
                "is_anomaly": is_anomaly,
                "severity": severity_band(risk_score),
            })
        return results


def generate_seed_events(hours_back: int = 72) -> List[Dict[str, Any]]:
    now = datetime.now(timezone.utc).replace(tzinfo=None)

    def ts(minutes_ago: int) -> datetime:
        return now - timedelta(minutes=minutes_ago)

    events: List[Dict[str, Any]] = [
        {"timestamp": ts(4180), "source_type": "auth", "source_ip": "185.220.101.44", "destination_ip": "10.0.1.14", "destination_port": 22, "protocol": "SSH", "bytes_transferred": 4820, "packet_count": 64, "duration_ms": 3200, "username": "admin", "hostname": "bastion-sg-01", "event_action": "ssh_auth_failed", "failed_attempts": 24, "raw_log": "sshd[18421]: Failed password for invalid user admin from 185.220.101.44 brute attempt"},
        {"timestamp": ts(4140), "source_type": "auth", "source_ip": "185.220.101.44", "destination_ip": "10.0.1.15", "destination_port": 22, "protocol": "SSH", "bytes_transferred": 4650, "packet_count": 58, "duration_ms": 3500, "username": "deploy", "hostname": "bastion-sg-02", "event_action": "ssh_auth_failed", "failed_attempts": 19, "raw_log": "sshd[21094]: Too many authentication failures credential stuffing"},
        {"timestamp": ts(3620), "source_type": "network", "source_ip": "91.134.188.209", "destination_ip": "10.0.4.22", "destination_port": 443, "protocol": "HTTPS", "bytes_transferred": 18400, "packet_count": 28, "duration_ms": 640, "username": "api-anon", "hostname": "api-gw-prod-01", "event_action": "http_waf_alert", "failed_attempts": 6, "raw_log": "GET /api/v1/orders?id=1 UNION SELECT email,password_hash FROM users--"},
        {"timestamp": ts(2150), "source_type": "network", "source_ip": "10.0.8.42", "destination_ip": "198.51.100.88", "destination_port": 443, "protocol": "HTTPS", "bytes_transferred": 84200000, "packet_count": 41200, "duration_ms": 18400, "username": "svc_analytics", "hostname": "etl-worker-04", "event_action": "outbound_bulk_transfer", "failed_attempts": 0, "raw_log": "netflow: outbound spike 84.2MB pg_dump archive upload via scp -r exfil"},
        {"timestamp": ts(1420), "source_type": "network", "source_ip": "10.0.3.119", "destination_ip": "45.155.205.17", "destination_port": 4444, "protocol": "TCP", "bytes_transferred": 124000, "packet_count": 190, "duration_ms": 9200, "username": "k.patel", "hostname": "fin-laptop-119", "event_action": "c2_beacon_detected", "failed_attempts": 1, "raw_log": "edr: powershell -enc outbound reverse shell beacon cobalt c2"},
        {"timestamp": ts(1120), "source_type": "system", "source_ip": "10.0.3.119", "destination_ip": "10.0.2.10", "destination_port": 445, "protocol": "SMB", "bytes_transferred": 540000, "packet_count": 820, "duration_ms": 4100, "username": "k.patel", "hostname": "dc-corp-01", "event_action": "smb_lateral_auth", "failed_attempts": 3, "raw_log": "win-event-4624: psexec SMB session initiated from 10.0.3.119 to dc-corp-01"},
        {"timestamp": ts(740), "source_type": "network", "source_ip": "192.42.116.198", "destination_ip": "10.0.0.5", "destination_port": 3389, "protocol": "TCP", "bytes_transferred": 41200, "packet_count": 1840, "duration_ms": 950, "username": None, "hostname": "fw-edge-02", "event_action": "port_scan_detected", "failed_attempts": 0, "raw_log": "ids: rapid nmap port scan sweep half-open probe from 192.42.116.198"},
        {"timestamp": ts(185), "source_type": "network", "source_ip": "203.0.113.77", "destination_ip": "10.0.4.1", "destination_port": 443, "protocol": "UDP", "bytes_transferred": 49500000, "packet_count": 92000, "duration_ms": 4200, "username": None, "hostname": "lb-ingress-01", "event_action": "ddos_syn_flood", "failed_attempts": 0, "raw_log": "edge-waf: volumetric DDoS udp amp flood rate limit exceeded"},
    ]

    rng = np.random.default_rng(9911)
    hosts = ["web-prod-01", "web-prod-02", "api-gw-prod-01", "auth-svc-01", "worker-node-03", "db-primary-01"]
    users = ["m.chen", "r.sharma", "a.kowalski", "j.rivera", "s.kim", "svc_metrics"]
    for _ in range(36):
        src_type = str(rng.choice(["network", "auth", "system"]))
        port = int(rng.choice([443, 80, 53, 5432, 22]))
        proto = "DNS" if port == 53 else "SSH" if port == 22 else "HTTPS"
        host = str(rng.choice(hosts))
        user = str(rng.choice(users))
        src_ip = f"10.0.5.{int(rng.integers(10, 30))}"
        dst_ip = f"10.0.4.{int(rng.integers(20, 60))}"
        events.append({
            "timestamp": ts(int(rng.integers(10, hours_back * 60))),
            "source_type": src_type,
            "source_ip": src_ip,
            "destination_ip": dst_ip,
            "destination_port": port,
            "protocol": proto,
            "bytes_transferred": int(rng.integers(450, 48000)),
            "packet_count": int(rng.integers(4, 60)),
            "duration_ms": int(rng.integers(80, 900)),
            "username": user,
            "hostname": host,
            "event_action": "https_request_ok",
            "failed_attempts": int(rng.random() > 0.9),
            "raw_log": f"{host}: normal {proto} flow {src_ip} -> {dst_ip}:{port} status=200",
        })
    return sorted(events, key=lambda e: e["timestamp"])
