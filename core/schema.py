from dataclasses import dataclass, field
from typing import Literal, Any

Severity = Literal["info", "low", "medium", "high"]
Status = Literal["completed", "partial", "skipped", "failed"]

@dataclass
class Evidence:
    id: str                 # e.g. "pdf.info.moddate"
    module: str             # e.g. "pdf_metadata"
    label: str              # human-readable name
    value: Any              # raw value found
    source: str             # e.g. "PDF Info dictionary"
    editable: bool          # can a user easily change this?
    verification: Literal["recorded", "validated", "n/a"] = "recorded"
    can_prove: str = ""
    cannot_prove: str = ""

@dataclass
class Finding:
    id: str
    module: str
    category: Literal["malware", "integrity", "content", "metadata", "info"]
    severity: Severity
    title: str
    detail: str             # plain-language explanation
    evidence_ids: list = field(default_factory=list)
    limitations: str = ""

@dataclass
class ModuleResult:
    module: str
    status: Status
    evidence: list = field(default_factory=list)
    findings: list = field(default_factory=list)
    warnings: list = field(default_factory=list)
    errors: list = field(default_factory=list)

@dataclass
class Assessment:
    malware_risk: Literal["no_known_threat", "unknown", "detected"]
    integrity_concern: Literal["none", "low", "medium", "high"]
    overall_status: Literal[
        "No known threat detected", "Suspicious elements found",
        "Known threat detected", "Analysis incomplete", "Unable to determine"]
    confidence: Literal["low", "medium", "high"]
    confidence_notes: list = field(default_factory=list)   # evidence limitations
    recommended_steps: list = field(default_factory=list)
