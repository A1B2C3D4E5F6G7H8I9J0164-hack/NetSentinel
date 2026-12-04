"""Alert data models for rule-based and ML detection."""

import time
import uuid
from dataclasses import dataclass, field
from enum import Enum


class Severity(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class AttackType(str, Enum):
    SYN_FLOOD = "syn_flood"
    PORT_SCAN = "port_scan"
    ICMP_FLOOD = "icmp_flood"
    UDP_FLOOD = "udp_flood"
    ARP_SPOOFING = "arp_spoofing"
    DNS_AMPLIFICATION = "dns_amplification"
    ML_ANOMALY = "ml_anomaly"


@dataclass(slots=True)
class Alert:
    attack_type: AttackType
    source_ip: str
    target_ip: str
    severity: Severity
    confidence: float
    explanation: str
    detector: str = "rule"
    evidence: dict = field(default_factory=dict)
    id: str = field(default_factory=lambda: str(uuid.uuid4()))
    timestamp: float = field(default_factory=time.time)

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "timestamp": self.timestamp,
            "attack_type": self.attack_type.value,
            "source_ip": self.source_ip,
            "target_ip": self.target_ip,
            "severity": self.severity.value,
            "confidence": round(self.confidence, 4),
            "explanation": self.explanation,
            "detector": self.detector,
            "evidence": self.evidence,
        }
