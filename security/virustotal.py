import os
import requests

from core.context import FileContext
from core.schema import Evidence, Finding, ModuleResult

MODULE_NAME = "virustotal"
VT_API_URL = "https://www.virustotal.com/api/v3/files/{sha256}"


def analyze(ctx: FileContext) -> ModuleResult:
    """
    Look up the file's SHA-256 hash on VirusTotal (API v3).
    Never uploads the raw file—only sends the SHA-256 fingerprint.
    Returns status='skipped' if VT_API_KEY is not configured.
    """
    api_key = os.environ.get("VT_API_KEY", "").strip()
    if not api_key:
        return ModuleResult(
            module=MODULE_NAME,
            status="skipped",
            warnings=["VirusTotal lookup skipped: VT_API_KEY environment variable is not set."],
        )

    evidence_list: list[Evidence] = []
    findings_list: list[Finding] = []
    warnings_list: list[str] = [
        "Privacy note: VirusTotal received this file's SHA-256 hash (not the file contents)."
    ]

    url = VT_API_URL.format(sha256=ctx.sha256)
    headers = {
        "x-apikey": api_key,
        "Accept": "application/json",
    }

    try:
        response = requests.get(url, headers=headers, timeout=15)

        # 404: Hash has never been seen by VirusTotal
        if response.status_code == 404:
            evidence_list.append(
                Evidence(
                    id="vt.lookup_status",
                    module=MODULE_NAME,
                    label="VirusTotal Hash Lookup Status",
                    value="not_found (404)",
                    source="VirusTotal API v3 (/files/{sha256})",
                    editable=False,
                    verification="validated",
                    can_prove="Whether this exact SHA-256 hash exists in VirusTotal's public dataset.",
                    cannot_prove="That an unknown or newly created file is safe.",
                )
            )
            findings_list.append(
                Finding(
                    id="vt.hash_not_found",
                    module=MODULE_NAME,
                    category="info",
                    severity="info",
                    title="Hash not found on VirusTotal",
                    detail=(
                        "Hash not found; this does not mean the file is safe. "
                        "Newly generated or private documents will not appear in VirusTotal unless previously submitted."
                    ),
                    evidence_ids=["vt.lookup_status"],
                    limitations="A 404 response only means no prior report exists for this exact SHA-256 hash.",
                )
            )
            return ModuleResult(
                module=MODULE_NAME,
                status="completed",
                evidence=evidence_list,
                findings=findings_list,
                warnings=warnings_list,
            )

        # 429: Rate limit exceeded
        if response.status_code == 429:
            return ModuleResult(
                module=MODULE_NAME,
                status="failed",
                warnings=warnings_list,
                errors=["VirusTotal API rate limit exceeded (HTTP 429). Try again later."],
            )

        # Other HTTP errors (401 invalid key, 403, 5xx, etc.)
        if response.status_code != 200:
            return ModuleResult(
                module=MODULE_NAME,
                status="failed",
                warnings=warnings_list,
                errors=[f"VirusTotal API returned HTTP {response.status_code}: {response.text[:200]}"],
            )

        payload = response.json()
        attributes = payload.get("data", {}).get("attributes", {})
        stats = attributes.get("last_analysis_stats", {})

        malicious_count = int(stats.get("malicious", 0))
        suspicious_count = int(stats.get("suspicious", 0))
        undetected_count = int(stats.get("undetected", 0))
        harmless_count = int(stats.get("harmless", 0))
        total_engines = malicious_count + suspicious_count + undetected_count + harmless_count

        evidence_list.append(
            Evidence(
                id="vt.analysis_stats",
                module=MODULE_NAME,
                label="VirusTotal Detection Counts",
                value={
                    "malicious": malicious_count,
                    "suspicious": suspicious_count,
                    "undetected": undetected_count,
                    "harmless": harmless_count,
                    "total_engines": total_engines,
                },
                source="VirusTotal API v3 (last_analysis_stats)",
                editable=False,
                verification="recorded",
                can_prove="Multi-engine detection counts reported by VirusTotal for this SHA-256 hash.",
                cannot_prove="Whether a zero-detection file is completely safe, or whether a single flag is a false positive.",
            )
        )

        if malicious_count > 0 or suspicious_count > 0:
            severity = "high" if malicious_count >= 3 else "medium"
            findings_list.append(
                Finding(
                    id="vt.detections_reported",
                    module=MODULE_NAME,
                    category="malware",
                    severity=severity,
                    title=(
                        f"VirusTotal reported {malicious_count} malicious and "
                        f"{suspicious_count} suspicious detection(s) out of {total_engines} engines"
                    ),
                    detail=(
                        f"VirusTotal multi-engine scan history reports {malicious_count} engine(s) flagging this hash "
                        f"as malicious and {suspicious_count} as suspicious (out of {total_engines} engines)."
                    ),
                    evidence_ids=["vt.analysis_stats"],
                    limitations="Vendor detections reflect third-party signatures and heuristics; low counts can occasionally be false positives.",
                )
            )
        else:
            findings_list.append(
                Finding(
                    id="vt.no_detections_reported",
                    module=MODULE_NAME,
                    category="info",
                    severity="info",
                    title=f"VirusTotal reported 0 detections across {total_engines} engines",
                    detail=(
                        f"VirusTotal reported 0 malicious and 0 suspicious detections out of {total_engines} engines "
                        "for this SHA-256 hash."
                    ),
                    evidence_ids=["vt.analysis_stats"],
                    limitations="Zero detections on VirusTotal does not guarantee a file is safe from novel or targeted threats.",
                )
            )

        return ModuleResult(
            module=MODULE_NAME,
            status="completed",
            evidence=evidence_list,
            findings=findings_list,
            warnings=warnings_list,
        )

    except requests.Timeout:
        return ModuleResult(
            module=MODULE_NAME,
            status="failed",
            warnings=warnings_list,
            errors=["VirusTotal API request timed out after 15 seconds."],
        )
    except requests.RequestException as req_exc:
        return ModuleResult(
            module=MODULE_NAME,
            status="failed",
            warnings=warnings_list,
            errors=[f"VirusTotal network request failed: {req_exc}"],
        )
    except Exception as exc:
        return ModuleResult(
            module=MODULE_NAME,
            status="failed",
            warnings=warnings_list,
            errors=[f"Unexpected VirusTotal module error: {exc}"],
        )
