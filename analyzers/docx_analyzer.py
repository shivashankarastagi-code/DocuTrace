from datetime import datetime
import io
import zipfile
import defusedxml.ElementTree as ET

from core.context import FileContext
from core.schema import Evidence, Finding, ModuleResult

MODULE_NAME = "docx_analyzer"

# Same ZIP safety limits used during upload validation
MAX_ZIP_ENTRIES = 500
MAX_UNCOMPRESSED_BYTES = 50 * 1024 * 1024  # 50 MB
MAX_COMPRESSION_RATIO = 100.0

# XML namespaces commonly found in OpenXML (.docx) packages
NS = {
    "cp": "http://schemas.openxmlformats.org/package/2006/metadata/core-properties",
    "dc": "http://purl.org/dc/elements/1.1/",
    "dcterms": "http://purl.org/dc/terms/",
    "ep": "http://schemas.openxmlformats.org/officeDocument/2006/extended-properties",
    "w": "http://schemas.openxmlformats.org/wordprocessingml/2006/main",
    "rel": "http://schemas.openxmlformats.org/package/2006/relationships",
    "ct": "http://schemas.openxmlformats.org/package/2006/content-types",
}

# Standard top-level prefixes expected inside a normal .docx archive
EXPECTED_PREFIXES = (
    "[Content_Types].xml",
    "_rels/",
    "docProps/",
    "word/",
    "customXml/",
)


def _parse_iso_timestamp(raw_value: str | None) -> datetime | None:
    """Best-effort parser for ISO-8601 timestamps in docProps/core.xml."""
    if not raw_value:
        return None
    cleaned = raw_value.strip()
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    try:
        return datetime.fromisoformat(cleaned)
    except ValueError:
        return None


def _get_text(root, path: str) -> str | None:
    """Safely extract stripped text from an XML element path, or None if missing/empty."""
    elem = root.find(path, NS)
    if elem is not None and elem.text and elem.text.strip():
        return elem.text.strip()
    return None


def _check_zip_safety(zf: zipfile.ZipFile) -> str | None:
    """Enforce ZIP bomb limits before reading any XML entry into memory."""
    entries = zf.infolist()
    if len(entries) > MAX_ZIP_ENTRIES:
        return f"Archive contains {len(entries)} entries (limit {MAX_ZIP_ENTRIES})."

    total_uncompressed = 0
    for info in entries:
        total_uncompressed += info.file_size
        if total_uncompressed > MAX_UNCOMPRESSED_BYTES:
            return "Total uncompressed size exceeds 50 MB safety limit."
        if info.compress_size > 0:
            if (info.file_size / info.compress_size) > MAX_COMPRESSION_RATIO:
                return f"Entry '{info.filename}' exceeds compression ratio safety limit."
        elif info.file_size > 0:
            return f"Malformed entry '{info.filename}' has 0 compressed bytes."
    return None


def analyze(ctx: FileContext) -> ModuleResult:
    """
    Safely inspect a DOCX file in memory using zipfile and defusedxml.
    Never extracts files to disk and never executes macros or external links.
    """
    if ctx.detected_format != "docx":
        return ModuleResult(
            module=MODULE_NAME,
            status="skipped",
            warnings=[f"Skipped DOCX analysis because detected format is '{ctx.detected_format}'."],
        )

    evidence_list: list[Evidence] = []
    findings_list: list[Finding] = []
    warnings_list: list[str] = []

    try:
        with open(ctx.path, "rb") as f:
            raw_bytes = f.read()

        with zipfile.ZipFile(io.BytesIO(raw_bytes), mode="r") as zf:
            safety_error = _check_zip_safety(zf)
            if safety_error:
                return ModuleResult(
                    module=MODULE_NAME,
                    status="failed",
                    errors=[f"DOCX safety check failed: {safety_error}"],
                )

            namelist = zf.namelist()
            name_set = set(namelist)

            # 1. Core Metadata (docProps/core.xml)
            creator = None
            last_modified_by = None
            created_raw = None
            modified_raw = None

            if "docProps/core.xml" in name_set:
                try:
                    core_root = ET.fromstring(zf.read("docProps/core.xml"))
                    creator = _get_text(core_root, "dc:creator")
                    last_modified_by = _get_text(core_root, "cp:lastModifiedBy")
                    created_raw = _get_text(core_root, "dcterms:created")
                    modified_raw = _get_text(core_root, "dcterms:modified")
                    revision = _get_text(core_root, "cp:revision")
                    title = _get_text(core_root, "dc:title")

                    core_fields = [
                        ("docx.core.creator", "Document Creator (Author)", creator, False),
                        ("docx.core.last_modified_by", "Last Modified By", last_modified_by, False),
                        ("docx.core.created", "Created Timestamp", created_raw, True),
                        ("docx.core.modified", "Modified Timestamp", modified_raw, True),
                        ("docx.core.revision", "Revision Number", revision, False),
                        ("docx.core.title", "Document Title", title, False),
                    ]

                    for ev_id, label, val, is_date in core_fields:
                        if val is not None:
                            evidence_list.append(
                                Evidence(
                                    id=ev_id,
                                    module=MODULE_NAME,
                                    label=label,
                                    value=val,
                                    source="docProps/core.xml",
                                    editable=True,
                                    verification="recorded",
                                    can_prove="What value is currently stored in the document's core XML properties.",
                                    cannot_prove=(
                                        "Verified creation/modification time; metadata dates can be freely edited "
                                        "or altered by system clock changes."
                                        if is_date
                                        else "True legal authorship or identity; user-editable property."
                                    ),
                                )
                            )
                except Exception as exc:
                    warnings_list.append(f"Could not parse docProps/core.xml: {exc}")

            # 2. Application Metadata (docProps/app.xml)
            if "docProps/app.xml" in name_set:
                try:
                    app_root = ET.fromstring(zf.read("docProps/app.xml"))
                    app_fields = [
                        ("docx.app.application", "Creating Application", _get_text(app_root, "ep:Application")),
                        ("docx.app.version", "Application Version", _get_text(app_root, "ep:AppVersion")),
                        ("docx.app.total_time", "Recorded Editing Time (Minutes)", _get_text(app_root, "ep:TotalTime")),
                        ("docx.app.company", "Company Property", _get_text(app_root, "ep:Company")),
                    ]

                    for ev_id, label, val in app_fields:
                        if val is not None:
                            evidence_list.append(
                                Evidence(
                                    id=ev_id,
                                    module=MODULE_NAME,
                                    label=label,
                                    value=val,
                                    source="docProps/app.xml",
                                    editable=True,
                                    verification="recorded",
                                    can_prove="The application metadata recorded inside docProps/app.xml.",
                                    cannot_prove="Whether the file was later re-saved or edited in another tool.",
                                )
                            )
                except Exception as exc:
                    warnings_list.append(f"Could not parse docProps/app.xml: {exc}")

            # 3. Metadata Consistency Checks
            created_dt = _parse_iso_timestamp(created_raw)
            modified_dt = _parse_iso_timestamp(modified_raw)

            if created_dt and modified_dt and modified_dt < created_dt:
                findings_list.append(
                    Finding(
                        id="docx.meta.modified_before_created",
                        module=MODULE_NAME,
                        category="metadata",
                        severity="low",
                        title="Modified timestamp is earlier than created timestamp",
                        detail=(
                            f"The recorded modified date ({modified_raw}) is earlier than the recorded created date "
                            f"({created_raw}). This can happen due to an incorrect system clock, file copying, "
                            "or manual metadata editing."
                        ),
                        evidence_ids=["docx.core.created", "docx.core.modified"],
                        limitations="Metadata timestamps are easily editable and do not prove intentional tampering.",
                    )
                )

            if creator and last_modified_by and creator != last_modified_by:
                findings_list.append(
                    Finding(
                        id="docx.meta.author_mismatch",
                        module=MODULE_NAME,
                        category="metadata",
                        severity="low",
                        title="Creator and lastModifiedBy differ",
                        detail=(
                            f"The document lists '{creator}' as creator and '{last_modified_by}' as lastModifiedBy. "
                            "This is very common when documents are shared, reviewed by colleagues, or created from "
                            "templates, and is not proof of tampering."
                        ),
                        evidence_ids=["docx.core.creator", "docx.core.last_modified_by"],
                        limitations="Account names in Office properties reflect local client settings and can be edited.",
                    )
                )

            # 4. Comments Check
            comment_parts = [n for n in namelist if n.startswith("word/comments") and n.endswith(".xml")]
            if comment_parts:
                evidence_list.append(
                    Evidence(
                        id="docx.structure.comments",
                        module=MODULE_NAME,
                        label="Comment XML Parts",
                        value=comment_parts,
                        source="DOCX ZIP entries",
                        editable=True,
                        verification="validated",
                        can_prove="Presence of comment XML parts inside the package.",
                        cannot_prove="Whether comments are visible or resolved in Word's UI.",
                    )
                )
                findings_list.append(
                    Finding(
                        id="docx.content.comments_present",
                        module=MODULE_NAME,
                        category="content",
                        severity="info",
                        title="Document contains review comments",
                        detail=(
                            f"Found comment data ({', '.join(comment_parts)}). Comments can contain reviewer notes "
                            "or leftover internal remarks that were not cleared before sharing."
                        ),
                        evidence_ids=["docx.structure.comments"],
                        limitations="Presence of comments does not indicate malicious intent.",
                    )
                )

            # 5. Tracked Changes Check
            if "word/document.xml" in name_set:
                try:
                    doc_root = ET.fromstring(zf.read("word/document.xml"))
                    ins_count = len(doc_root.findall(".//w:ins", NS))
                    del_count = len(doc_root.findall(".//w:del", NS))

                    if ins_count > 0 or del_count > 0:
                        evidence_list.append(
                            Evidence(
                                id="docx.content.tracked_changes_count",
                                module=MODULE_NAME,
                                label="Tracked Changes Elements (w:ins / w:del)",
                                value={"insertions": ins_count, "deletions": del_count},
                                source="word/document.xml",
                                editable=True,
                                verification="validated",
                                can_prove="Exact count of unaccepted tracked insertion and deletion tags in document.xml.",
                                cannot_prove="Complete editing history; accepted or non-tracked edits leave no w:ins/w:del tags.",
                            )
                        )
                        findings_list.append(
                            Finding(
                                id="docx.content.tracked_changes",
                                module=MODULE_NAME,
                                category="content",
                                severity="low",
                                title="Unaccepted tracked changes found in document",
                                detail=(
                                    f"Found {ins_count} tracked insertion(s) and {del_count} tracked deletion(s) in "
                                    "word/document.xml. Prior text additions or deletions may still be readable in the XML."
                                ),
                                evidence_ids=["docx.content.tracked_changes_count"],
                                limitations="Only captures changes made while Track Changes was active and not yet accepted/rejected.",
                            )
                        )
                except Exception as exc:
                    warnings_list.append(f"Could not parse word/document.xml for tracked changes: {exc}")

            # 6. Macros Check
            macro_parts = [n for n in namelist if "vbaproject.bin" in n.lower()]
            macro_content_types = []

            if "[Content_Types].xml" in name_set:
                try:
                    ct_root = ET.fromstring(zf.read("[Content_Types].xml"))
                    for elem in ct_root:
                        ctype = elem.attrib.get("ContentType", "")
                        if "macroEnabled" in ctype or "vbaProject" in ctype:
                            macro_content_types.append(ctype)
                except Exception as exc:
                    warnings_list.append(f"Could not parse [Content_Types].xml: {exc}")

            if macro_parts or macro_content_types:
                evidence_list.append(
                    Evidence(
                        id="docx.security.macros",
                        module=MODULE_NAME,
                        label="VBA Macro Indicators",
                        value={"parts": macro_parts, "content_types": macro_content_types},
                        source="DOCX package & [Content_Types].xml",
                        editable=False,
                        verification="validated",
                        can_prove="Presence of embedded VBA macro binaries or macro-enabled content types.",
                        cannot_prove="Whether the macro code itself is malicious or benign automation.",
                    )
                )
                findings_list.append(
                    Finding(
                        id="docx.security.macros_present",
                        module=MODULE_NAME,
                        category="malware",
                        severity="high",
                        title="VBA macros detected inside DOCX package",
                        detail=(
                            "Standard .docx files should not contain VBA macro binaries (vbaProject.bin). "
                            "Macros can execute code when enabled by a user and deserve careful review before opening."
                        ),
                        evidence_ids=["docx.security.macros"],
                        limitations="Static detection confirms macros exist, not whether their logic is harmful.",
                    )
                )

            # 7. Embedded Objects
            embedded_parts = [
                n for n in namelist
                if n.startswith("word/embeddings/") and not n.endswith("/")
            ]
            if embedded_parts:
                evidence_list.append(
                    Evidence(
                        id="docx.security.embeddings",
                        module=MODULE_NAME,
                        label="Embedded OLE/Package Objects",
                        value=embedded_parts,
                        source="word/embeddings/",
                        editable=False,
                        verification="validated",
                        can_prove="Presence of embedded files or OLE objects inside the document.",
                        cannot_prove="Whether the embedded objects are benign attachments or malicious payloads.",
                    )
                )
                findings_list.append(
                    Finding(
                        id="docx.security.embedded_objects",
                        module=MODULE_NAME,
                        category="malware",
                        severity="medium",
                        title=f"Document contains {len(embedded_parts)} embedded object(s)",
                        detail=(
                            f"Found embedded files under word/embeddings/: {', '.join(embedded_parts)}. "
                            "Embedded objects can bundle other documents, spreadsheets, or executables inside a Word file."
                        ),
                        evidence_ids=["docx.security.embeddings"],
                        limitations="Embedded files are common for legitimate attachments; inspect them before trusting.",
                    )
                )

            # 8. External Relationships
            rels_files = [n for n in namelist if n.endswith(".rels")]
            external_rels = []

            for rel_path in rels_files:
                try:
                    rel_root = ET.fromstring(zf.read(rel_path))
                    for rel_elem in rel_root.findall("rel:Relationship", NS):
                        target_mode = rel_elem.attrib.get("TargetMode", "")
                        if target_mode.lower() == "external":
                            rel_type = rel_elem.attrib.get("Type", "")
                            target = rel_elem.attrib.get("Target", "")
                            short_type = rel_type.rsplit("/", 1)[-1] if "/" in rel_type else rel_type
                            external_rels.append(
                                {
                                    "rels_file": rel_path,
                                    "type": short_type,
                                    "target": target,
                                }
                            )
                except Exception as exc:
                    warnings_list.append(f"Could not parse relationship file '{rel_path}': {exc}")

            if external_rels:
                has_attached_template = any(
                    item["type"].lower() == "attachedtemplate" for item in external_rels
                )
                evidence_list.append(
                    Evidence(
                        id="docx.security.external_relationships",
                        module=MODULE_NAME,
                        label="External XML Relationships",
                        value=external_rels,
                        source="DOCX .rels files",
                        editable=True,
                        verification="validated",
                        can_prove="External URLs or network paths referenced by the document.",
                        cannot_prove="Whether the external endpoint is benign (e.g. a website link) or malicious.",
                    )
                )
                findings_list.append(
                    Finding(
                        id="docx.security.external_links",
                        module=MODULE_NAME,
                        category="malware" if has_attached_template else "content",
                        severity="high" if has_attached_template else "medium",
                        title=(
                            "External remote template (attachedTemplate) referenced"
                            if has_attached_template
                            else f"Document contains {len(external_rels)} external relationship(s)"
                        ),
                        detail=(
                            "This document references external targets (such as hyperlinks, remote images, or an "
                            "external template). Remote templates or external resources can leak IP addresses or fetch "
                            "remote payloads when opened."
                        ),
                        evidence_ids=["docx.security.external_relationships"],
                        limitations="Standard clickable hyperlinks also appear as TargetMode='External'; check the target URLs.",
                    )
                )

            # 9. Unusual or Unexpected Package Parts
            unexpected_parts = [
                n for n in namelist
                if not n.startswith(EXPECTED_PREFIXES)
            ]
            if unexpected_parts:
                evidence_list.append(
                    Evidence(
                        id="docx.structure.unexpected_parts",
                        module=MODULE_NAME,
                        label="Unexpected Top-Level ZIP Parts",
                        value=unexpected_parts,
                        source="DOCX ZIP directory",
                        editable=True,
                        verification="validated",
                        can_prove="Presence of non-standard files or folders inside the DOCX ZIP container.",
                        cannot_prove="Intent behind custom parts; some third-party tools add custom metadata folders.",
                    )
                )
                findings_list.append(
                    Finding(
                        id="docx.integrity.unexpected_parts",
                        module=MODULE_NAME,
                        category="integrity",
                        severity="low",
                        title=f"Unexpected package parts found ({len(unexpected_parts)})",
                        detail=(
                            f"Found non-standard archive entries outside standard OpenXML folders: "
                            f"{', '.join(unexpected_parts)}. Legitimate plugins sometimes add custom parts, "
                            "but arbitrary files can also be hidden inside a DOCX ZIP."
                        ),
                        evidence_ids=["docx.structure.unexpected_parts"],
                        limitations="Non-standard parts alone do not prove tampering or malware.",
                    )
                )

        return ModuleResult(
            module=MODULE_NAME,
            status="completed",
            evidence=evidence_list,
            findings=findings_list,
            warnings=warnings_list,
        )

    except zipfile.BadZipFile:
        return ModuleResult(
            module=MODULE_NAME,
            status="failed",
            errors=["File is not a valid ZIP/DOCX archive."],
        )
    except Exception as exc:
        return ModuleResult(
            module=MODULE_NAME,
            status="failed",
            errors=[f"DOCX analysis failed: {exc}"],
        )
