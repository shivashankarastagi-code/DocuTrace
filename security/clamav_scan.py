"""DocuTrace ClamAV integration.

Why this file exists
--------------------
This module connects to a ClamAV daemon (clamd) over a network socket and
scans uploaded files for known malware signatures. It uses the pyclamd
library, which speaks the ClamAV protocol directly — no local ClamAV
installation is required on the app host.

Key behaviours:
- A clean scan returns status="completed" with no known threat.
- A detection returns status="completed" with a malware finding.
- A scanner error returns status="failed" with an error message (NOT treated
  as clean).
- A timeout returns status="failed".
- If the daemon is unreachable, status="failed" with connection error.
"""

import socket
from typing import Any

import pyclamd as clamd

from core.config import settings
from core.context import FileContext
from core.schema import Evidence, Finding, ModuleResult


# Default timeout for ClamAV operations (seconds)
CLAMAV_TIMEOUT = 60


def _connect_clamd() -> clamd.ClamdNetworkSocket:
    """Connect to the ClamAV daemon.

    Returns a connected ClamdNetworkSocket, or raises an exception if the
    daemon is unreachable.
    """
    cd = clamd.ClamdNetworkSocket(
        host=settings.clamd_host,
        port=settings.clamd_port,
        timeout=CLAMAV_TIMEOUT,
    )
    # Force a connection by pinging
    cd.ping()
    return cd


def analyze(ctx: FileContext) -> ModuleResult:
    """Scan the file at ``ctx.path`` using ClamAV.

    Args:
        ctx: FileContext with the path to the temp copy of the uploaded file.

    Returns:
        ModuleResult with scan outcome.
    """
    try:
        cd = _connect_clamd()
    except (
        socket.error,
        socket.gaierror,
        OSError,
        clamd.ConnectionError,
    ) as exc:
        return ModuleResult(
            module="clamav_scan",
            status="failed",
            errors=[
                f"Could not connect to ClamAV daemon at "
                f"{settings.clamd_host}:{settings.clamd_port}: {exc}"
            ],
        )

    # Engine + signature database version. This is evidence that a signature
    # database is actually loaded. It is best-effort: a failure here should
    # not turn a real scan into a failed scan.
    engine_version = None
    try:
        engine_version = str(cd.version()).strip()
    except Exception:
        engine_version = None

    def _engine_evidence() -> list[Evidence]:
        if not engine_version:
            return []
        return [
            Evidence(
                id="clamav.engine.version",
                module="clamav_scan",
                label="ClamAV engine / database",
                value=engine_version,
                source=(
                    f"ClamAV daemon "
                    f"({settings.clamd_host}:{settings.clamd_port})"
                ),
                editable=False,
                verification="validated",
                can_prove=(
                    "The ClamAV daemon reported its engine and signature "
                    "database version at scan time."
                ),
                cannot_prove=(
                    "That the database was the very latest available, or "
                    "that every possible threat is covered."
                ),
            )
        ]


    try:
        # Scan file contents through ClamAV INSTREAM.
        # This avoids passing a host filesystem path into Docker.
        with open(ctx.path, "rb") as file_handle:
            file_data = file_handle.read()

        scan_result = cd.scan_stream(file_data)

                # pyclamd 0.4.0 returns None for a clean scan.
        if scan_result is None:
            status_word = "OK"
            signature_name = None

        elif isinstance(scan_result, dict) and scan_result:
            file_result = next(iter(scan_result.values()))

            if not isinstance(file_result, (list, tuple)) or len(file_result) < 1:
                return ModuleResult(
                    module="clamav_scan",
                    status="failed",
                    errors=["ClamAV returned an invalid scan response."],
                )

            status_word = str(file_result[0]).upper()
            signature_name = file_result[1] if len(file_result) > 1 else None

        else:
            return ModuleResult(
                module="clamav_scan",
                status="failed",
                errors=["ClamAV returned an invalid scan response."],
            )

        if status_word == "OK":
            return ModuleResult(
                module="clamav_scan",
                status="completed",
                evidence=[
                    Evidence(
                        id="clamav.scan.result",
                        module="clamav_scan",
                        label="ClamAV scan result",
                        value="No malware signatures matched",
                        source=f"ClamAV daemon ({settings.clamd_host}:{settings.clamd_port})",
                        editable=False,
                        verification="validated",
                        can_prove="No known ClamAV signature matched the file at scan time.",
                        cannot_prove="That the file is completely harmless.",
                    )
                ] + _engine_evidence(),
                findings=[
                    Finding(
                        id="clamav.no_known_threat",
                        module="clamav_scan",
                        category="scan_status",
                        severity="info",
                        title="No known malware signatures matched",
                        detail="ClamAV found no matching signature. This does not prove the file is harmless.",
                        evidence_ids=["clamav.scan.result"],
                        limitations="New or modified malware may not be detected.",
                    )
                ],
            )

        if status_word == "FOUND":
            threat_name = str(signature_name or "Unknown signature")

            return ModuleResult(
                module="clamav_scan",
                status="completed",
                evidence=[
                    Evidence(
                        id="clamav.scan.result",
                        module="clamav_scan",
                        label="ClamAV scan result",
                        value=f"Threat detected: {threat_name}",
                        source=f"ClamAV daemon ({settings.clamd_host}:{settings.clamd_port})",
                        editable=False,
                        verification="validated",
                        can_prove=f"ClamAV matched signature '{threat_name}'.",
                        cannot_prove="Whether the detection is a false positive.",
                    )
                ] + _engine_evidence(),
                findings=[
                    Finding(
                        id="clamav.threat_detected",
                        module="clamav_scan",
                        category="malware",
                        severity="high",
                        title="Known malware signature matched",
                        detail=f"ClamAV detected: {threat_name}",
                        evidence_ids=["clamav.scan.result"],
                        limitations="Signature detection can produce false positives.",
                    )
                ],
            )

        # ERROR and all unrecognized responses must NOT mean malware detected.
        return ModuleResult(
            module="clamav_scan",
            status="failed",
            errors=[
                f"ClamAV returned an error or unexpected status: "
                f"{status_word} {signature_name or ''}".strip()
            ],
        )

    except clamd.ConnectionError as exc:
        return ModuleResult(
            module="clamav_scan",
            status="failed",
            errors=[f"ClamAV scan error: {exc}"],
        )
    except socket.timeout:
        return ModuleResult(
            module="clamav_scan",
            status="failed",
            errors=["ClamAV scan timed out."],
        )
    except Exception as exc:  # noqa: BLE001
        return ModuleResult(
            module="clamav_scan",
            status="failed",
            errors=[f"Unexpected ClamAV error: {type(exc).__name__}: {exc}"],
        )