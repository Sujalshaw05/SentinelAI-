"""SQLAlchemy PostgreSQL models matching SentinelAI's React frontend schema."""

import os
from datetime import datetime, timezone

from sqlalchemy import (
    JSON,
    Boolean,
    Column,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    String,
    Text,
    create_engine,
)
from sqlalchemy.orm import declarative_base, relationship, sessionmaker

DATABASE_URL = os.getenv(
    "DATABASE_URL",
    "postgresql+psycopg://sentinel:change_me_local@localhost:5432/sentinelai",
)

engine = create_engine(DATABASE_URL, pool_pre_ping=True)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()


def utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def iso(dt: datetime | None) -> str:
    if dt is None:
        return utcnow().isoformat() + "Z"
    return dt.isoformat() + ("Z" if dt.tzinfo is None else "")


class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    uid = Column(String(128), unique=True, nullable=False, index=True)
    email = Column(String(255), unique=True, nullable=False, index=True)
    display_name = Column(String(255), nullable=True)
    password_hash = Column(String(255), nullable=True)
    role = Column(String(32), default="analyst", nullable=False)
    created_at = Column(DateTime, default=utcnow, nullable=False)
    last_login_at = Column(DateTime, default=utcnow, nullable=False)

    def to_dict(self):
        return {
            "id": self.id,
            "uid": self.uid,
            "email": self.email,
            "displayName": self.display_name,
            "role": self.role,
        }


class Incident(Base):
    __tablename__ = "incidents"

    id = Column(Integer, primary_key=True, index=True)
    incident_code = Column(String(32), unique=True, nullable=False, index=True)
    title = Column(String(255), nullable=False)
    description = Column(Text, nullable=False)
    threat_category = Column(String(64), nullable=False)
    severity = Column(String(16), nullable=False)
    risk_score = Column(Float, nullable=False)
    status = Column(String(32), default="open", nullable=False)
    source_ips = Column(JSON, default=list, nullable=False)
    affected_hosts = Column(JSON, default=list, nullable=False)
    affected_users = Column(JSON, default=list, nullable=False)
    event_count = Column(Integer, default=1, nullable=False)
    ml_confidence = Column(Float, default=0.0, nullable=False)
    anomaly_score_avg = Column(Float, default=0.0, nullable=False)
    detection_source = Column(String(32), default="hybrid", nullable=False)
    ai_summary = Column(Text, nullable=True)
    ai_explanation = Column(JSON, nullable=True)
    assigned_to_user_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    owner_user_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    first_seen_at = Column(DateTime, default=utcnow, nullable=False)
    last_seen_at = Column(DateTime, default=utcnow, nullable=False)
    created_at = Column(DateTime, default=utcnow, nullable=False)
    updated_at = Column(DateTime, default=utcnow, nullable=False)

    events = relationship("SecurityEvent", back_populates="incident")

    def to_dict(self):
        return {
            "id": self.id,
            "incidentCode": self.incident_code,
            "title": self.title,
            "description": self.description,
            "threatCategory": self.threat_category,
            "severity": self.severity,
            "riskScore": round(float(self.risk_score), 1),
            "status": self.status,
            "sourceIps": self.source_ips or [],
            "affectedHosts": self.affected_hosts or [],
            "affectedUsers": self.affected_users or [],
            "eventCount": self.event_count,
            "mlConfidence": round(float(self.ml_confidence), 4),
            "anomalyScoreAvg": round(float(self.anomaly_score_avg), 4),
            "detectionSource": self.detection_source,
            "aiSummary": self.ai_summary,
            "aiExplanation": self.ai_explanation,
            "firstSeenAt": iso(self.first_seen_at),
            "lastSeenAt": iso(self.last_seen_at),
            "createdAt": iso(self.created_at),
            "updatedAt": iso(self.updated_at),
        }


class SecurityEvent(Base):
    __tablename__ = "security_events"

    id = Column(Integer, primary_key=True, index=True)
    event_uuid = Column(String(32), unique=True, nullable=False, index=True)
    timestamp = Column(DateTime, default=utcnow, nullable=False, index=True)
    source_type = Column(String(16), nullable=False)
    source_ip = Column(String(64), nullable=False, index=True)
    destination_ip = Column(String(64), nullable=False)
    destination_port = Column(Integer, nullable=False)
    protocol = Column(String(16), nullable=False)
    bytes_transferred = Column(Integer, default=0, nullable=False)
    packet_count = Column(Integer, default=1, nullable=False)
    duration_ms = Column(Integer, default=120, nullable=False)
    username = Column(String(120), nullable=True)
    hostname = Column(String(120), nullable=False)
    event_action = Column(String(120), nullable=False)
    failed_attempts = Column(Integer, default=0, nullable=False)
    raw_log = Column(Text, nullable=False)
    threat_label = Column(String(64), nullable=False)
    threat_probability = Column(Float, nullable=False)
    class_probabilities = Column(JSON, default=dict, nullable=False)
    anomaly_score = Column(Float, nullable=False)
    risk_score = Column(Float, nullable=False)
    is_anomaly = Column(Boolean, default=False, nullable=False)
    severity = Column(String(16), nullable=False)
    incident_id = Column(Integer, ForeignKey("incidents.id", ondelete="SET NULL"), nullable=True)
    created_by_user_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    created_at = Column(DateTime, default=utcnow, nullable=False)

    incident = relationship("Incident", back_populates="events")

    def to_dict(self):
        return {
            "id": self.id,
            "eventUuid": self.event_uuid,
            "timestamp": iso(self.timestamp),
            "sourceType": self.source_type,
            "sourceIp": self.source_ip,
            "destinationIp": self.destination_ip,
            "destinationPort": self.destination_port,
            "protocol": self.protocol,
            "bytesTransferred": self.bytes_transferred,
            "packetCount": self.packet_count,
            "durationMs": self.duration_ms,
            "username": self.username,
            "hostname": self.hostname,
            "eventAction": self.event_action,
            "failedAttempts": self.failed_attempts,
            "rawLog": self.raw_log,
            "threatLabel": self.threat_label,
            "threatProbability": round(float(self.threat_probability), 4),
            "classProbabilities": self.class_probabilities or {},
            "anomalyScore": round(float(self.anomaly_score), 4),
            "riskScore": round(float(self.risk_score), 1),
            "isAnomaly": bool(self.is_anomaly),
            "severity": self.severity,
            "incidentId": self.incident_id,
        }


class ModelRun(Base):
    __tablename__ = "model_runs"

    id = Column(Integer, primary_key=True, index=True)
    model_name = Column(String(120), nullable=False)
    model_type = Column(String(32), nullable=False)
    algorithm = Column(String(120), nullable=False)
    accuracy = Column(Float, nullable=False)
    precision_score = Column(Float, nullable=False)
    recall_score = Column(Float, nullable=False)
    f1_score = Column(Float, nullable=False)
    auc_roc = Column(Float, nullable=False)
    contamination_rate = Column(Float, nullable=True)
    samples_analyzed = Column(Integer, nullable=False)
    anomalies_detected = Column(Integer, nullable=False)
    feature_importances = Column(JSON, default=list, nullable=False)
    confusion_matrix = Column(JSON, nullable=True)
    notes = Column(Text, nullable=True)
    triggered_by_user_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    trained_at = Column(DateTime, default=utcnow, nullable=False)

    def to_dict(self):
        return {
            "id": self.id,
            "modelName": self.model_name,
            "modelType": self.model_type,
            "algorithm": self.algorithm,
            "accuracy": round(float(self.accuracy), 3),
            "precisionScore": round(float(self.precision_score), 3),
            "recallScore": round(float(self.recall_score), 3),
            "f1Score": round(float(self.f1_score), 3),
            "aucRoc": round(float(self.auc_roc), 3),
            "contaminationRate": self.contamination_rate,
            "samplesAnalyzed": self.samples_analyzed,
            "anomaliesDetected": self.anomalies_detected,
            "featureImportances": self.feature_importances or [],
            "confusionMatrix": self.confusion_matrix,
            "notes": self.notes,
            "trainedAt": iso(self.trained_at),
        }


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    user_email = Column(String(255), nullable=False)
    action = Column(String(120), nullable=False)
    target_type = Column(String(64), nullable=False)
    target_id = Column(String(64), nullable=True)
    details = Column(Text, nullable=True)
    created_at = Column(DateTime, default=utcnow, nullable=False)

    def to_dict(self):
        return {
            "id": self.id,
            "userEmail": self.user_email,
            "action": self.action,
            "targetType": self.target_type,
            "targetId": self.target_id,
            "details": self.details,
            "createdAt": iso(self.created_at),
        }
