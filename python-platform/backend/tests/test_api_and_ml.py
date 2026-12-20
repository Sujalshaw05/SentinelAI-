"""Pytest validation suite for SentinelAI ML pipeline and FastAPI endpoints."""

import os

os.environ.setdefault("JWT_SECRET_KEY", "test-only-ephemeral-key-for-pytest")

from app.ml.pipeline import HybridThreatDetector


def test_brute_force_detection_scores_high():
    detector = HybridThreatDetector()
    events = [
        {
            "source_type": "auth",
            "source_ip": "185.220.101.44",
            "destination_ip": "10.0.1.14",
            "destination_port": 22,
            "protocol": "SSH",
            "bytes_transferred": 5400,
            "packet_count": 72,
            "duration_ms": 2400,
            "username": "root",
            "hostname": "bastion-01",
            "event_action": "ssh_auth_failed",
            "failed_attempts": 28,
            "raw_log": "Failed password for root brute force lockout",
        }
    ]
    results = detector.score_events(events)
    assert len(results) == 1
    assert results[0]["threat_label"] == "Brute Force"
    assert results[0]["risk_score"] >= 60.0
    assert results[0]["is_anomaly"] is True


def test_normal_https_remains_low_risk():
    detector = HybridThreatDetector()
    events = [
        {
            "source_type": "network",
            "source_ip": "10.0.5.19",
            "destination_ip": "10.0.4.25",
            "destination_port": 443,
            "protocol": "HTTPS",
            "bytes_transferred": 12400,
            "packet_count": 14,
            "duration_ms": 180,
            "username": "m.chen",
            "hostname": "web-prod-01",
            "event_action": "https_request_ok",
            "failed_attempts": 0,
            "raw_log": "GET /healthz HTTP/1.1 200 ok",
        }
    ]
    results = detector.score_events(events)
    assert results[0]["threat_label"] == "Normal"
    assert results[0]["risk_score"] < 45.0
