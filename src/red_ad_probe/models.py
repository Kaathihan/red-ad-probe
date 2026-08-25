"""Data models for red-ad-probe findings and assessment results."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any


class Severity(str, Enum):
    """Severity rating for security findings."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        order = {
            Severity.CRITICAL: 4,
            Severity.HIGH: 3,
            Severity.MEDIUM: 2,
            Severity.LOW: 1,
            Severity.INFO: 0,
        }
        return order[self]


@dataclass(frozen=True)
class Finding:
    """Represents a single security posture or reconnaissance finding."""

    id: str
    title: str
    severity: Severity
    category: str
    description: str
    evidence: str
    mitre_attack: str
    owasp: str
    remediation: str
    target: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Serialize finding to a JSON-compatible dictionary."""
        data = asdict(self)
        data["severity"] = self.severity.value
        return data


@dataclass
class AssessmentReport:
    """Base report structure shared by external recon and cloud posture probes."""

    target: str = ""
    mode: str = "assessment"
    generated_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    metadata: dict[str, Any] = field(default_factory=dict)
    findings: list[Finding] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    def summary_counts(self) -> dict[str, int]:
        """Return counts of findings grouped by severity."""
        counts = {sev.value: 0 for sev in Severity}
        for finding in self.findings:
            counts[finding.severity.value] += 1
        return counts

    def sorted_findings(self) -> list[Finding]:
        """Return findings ordered from highest to lowest severity."""
        return sorted(
            self.findings,
            key=lambda item: (-item.severity.rank, item.id),
        )

    def to_dict(self) -> dict[str, Any]:
        """Serialize the report to a JSON-compatible dictionary."""
        return {
            "mode": self.mode,
            "target": self.target,
            "generated_at": self.generated_at,
            "summary": self.summary_counts(),
            "metadata": self.metadata,
            "findings": [f.to_dict() for f in self.sorted_findings()],
            "errors": list(self.errors),
        }


@dataclass
class ReconResult(AssessmentReport):
    """Result of passive/authorized external identity & domain reconnaissance."""

    mode: str = "external-recon"


@dataclass
class ProbeResult(AssessmentReport):
    """Result of read-only cloud identity (Entra/M365) posture probing."""

    mode: str = "cloud-probe"
