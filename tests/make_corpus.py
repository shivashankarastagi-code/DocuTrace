"""
tests/make_corpus.py
====================

Generates the DocuTrace test corpus: harmless synthetic files with known
ground truth, used by M4 tests and by teammates' analyzer modules.

Every file is created from scratch in Python. Nothing is downloaded.
Nothing here is malicious:

- The PDF "JavaScript" file only contains the text app.alert(...) as a
  document action - it is not executed by this script.
- The DOCX "vba stub" contains a clearly-labelled dummy byte string, not a
  macro.
- The zip bomb is tiny on disk and exists only to check size/ratio limits.

Run:
    python tests/make_corpus.py

It writes every file into tests/corpus/ and rewrites tests/manifest.csv.
"""

from __future__ import annotations

import struct
import zlib
import zipfile
from pathlib import Path

from PIL import Image

CORPUS_DIR = Path(__file__).resolve().parent / "corpus"
MANIFEST_PATH = Path(__file__).resolve().parent / "manifest.csv"

# PDF metadata dates use the PDF date format D:YYYYMMDDHHmmSSZ (Z = UTC).
# Metadata dates are editable: they are recorded ground truth only, never
# proof of when something happened.
_CREATION = "D:20240601120000Z"
_MOD_LATER = "D:20240602120000Z"     # after creation (a normal, consistent file)
_MOD_EARLIER = "D:20240101090000Z"   # before creation (edited / inconsistent)


# ---------------------------------------------------------------------------
# Minimal PDF builder (standard library only - no reportlab / PyMuPDF needed)
# ---------------------------------------------------------------------------

class _PdfBuilder:
    """Builds a minimal PDF in memory, tracking byte offsets for the xref table."""

    def __init__(self) -> None:
        self.buf = bytearray(b"%PDF-1.4\n")
        self.offsets: dict[int, int] = {}

    def object(self, num: int, content: bytes) -> None:
        """Append an indirect object:  '<num> 0 obj\n<content>\nendobj\n'."""
        self.offsets[num] = len(self.buf)
        self.buf += f"{num} 0 obj\n".encode()
        self.buf += content
        self.buf += b"\nendobj\n"

    def stream_object(self, num: int, content: bytes) -> None:
        """Append a stream object (PDF content, embedded file, ...)."""
        header = f"<< /Length {len(content)} >>\nstream\n".encode()
        self.object(num, header + content + b"\nendstream")

    def finish(self, root: int = 1, info: int = 6) -> bytes:
        """Write the xref table, trailer, startxref and %%EOF, return bytes."""
        xref_at = len(self.buf)
        self.buf += b"xref\n"
        self.buf += f"0 {len(self.offsets) + 1}\n".encode()
        self.buf += b"0000000000 65535 f \n"
        for num in sorted(self.offsets):
            self.buf += f"{self.offsets[num]:010d} 00000 n \n".encode()
        self.buf += (
            f"trailer\n<< /Size {len(self.offsets) + 1} "
            f"/Root {root} 0 R /Info {info} 0 R >>\n".encode()
        )
        self.buf += b"startxref\n" + f"{xref_at}\n".encode() + b"%%EOF\n"
        return bytes(self.buf)


def _append_incremental(
    base: bytes, base_xref_offset: int, objects: dict[int, bytes], size: int
) -> bytes:
    """Append an incremental PDF update (new objects + new xref/trailer).

    Readers follow the /Prev chain and merge revisions, so the LAST revision's
    metadata wins.  This simulates "edit then save with incremental=True".
    """
    buf = bytearray(base)
    offsets: dict[int, int] = {}
    for num, content in objects.items():
        offsets[num] = len(buf)
        buf += f"{num} 0 obj\n".encode()
        buf += content
        buf += b"\nendobj\n"
    xref_at = len(buf)
    buf += b"xref\n"
    buf += f"{min(offsets)} {len(offsets)}\n".encode()
    for num in sorted(offsets):
        buf += f"{offsets[num]:010d} 00000 n \n".encode()
    buf += (
        f"trailer\n<< /Size {size} /Root 1 0 R /Info {max(objects)} 0 R "
        f"/Prev {base_xref_offset} >>\n".encode()
    )
    buf += b"startxref\n" + f"{xref_at}\n".encode() + b"%%EOF\n"
    return bytes(buf)


# ---------------------------------------------------------------------------
# PDF corpus files
# ---------------------------------------------------------------------------

def make_clean_pdf() -> bytes:
    """A valid, boring PDF: one page, consistent metadata, no extras.

    Expected result: no suspicious findings (metadata only, info level).
    """
    b = _PdfBuilder()
    b.object(1, b"<< /Type /Catalog /Pages 2 0 R >>")
    b.object(2, b"<< /Type /Pages /Kids [3 0 R] /Count 1 "
                b"/Resources << /Font << /F1 4 0 R >> >> >>")
    b.object(3, b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 5 0 R >>")
    b.object(4, b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
    b.stream_object(5, b"BT /F1 12 Tf 100 700 Td (Clean DocuTrace test PDF) Tj ET")
    info = (
        b"<< /Title (Clean DocuTrace PDF) /Author (DocuTrace Test Author) "
        b"/Subject (test corpus) /Creator (make_corpus.py) /Producer (DocuTrace) "
        b"/CreationDate (" + _CREATION.encode() + b") "
        b"/ModDate (" + _MOD_LATER.encode() + b") >>"
    )
    b.object(6, info)
    return b.finish()


def make_pdf_meta_edited() -> bytes:
    """PDF whose Info dictionary was edited: ModDate earlier than CreationDate.

    Expected result: metadata finding - dates inconsistent / metadata edited.
    Note: an edited ModDate does NOT prove tampering; dates are user-editable.
    """
    b = _PdfBuilder()
    b.object(1, b"<< /Type /Catalog /Pages 2 0 R >>")
    b.object(2, b"<< /Type /Pages /Kids [3 0 R] /Count 1 "
                b"/Resources << /Font << /F1 4 0 R >> >> >>")
    b.object(3, b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 5 0 R >>")
    b.object(4, b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
    b.stream_object(5, b"BT /F1 12 Tf 100 700 Td (Edited metadata PDF) Tj ET")
    info = (
        b"<< /Title (Edited DocuTrace PDF) /Author (Editor) "
        b"/Subject (metadata edited for testing) /Creator (make_corpus.py) "
        b"/Producer (DocuTrace) "
        b"/CreationDate (" + _CREATION.encode() + b") "
        b"/ModDate (" + _MOD_EARLIER.encode() + b") >>"
    )
    b.object(6, info)
    return b.finish()


def make_pdf_incremental() -> bytes:
    """PDF edited with an incremental save: base file + appended revision.

    The final revision's Info dictionary has ModDate earlier than CreationDate.
    Expected result: metadata finding - metadata changed via incremental save.
    """
    base = _PdfBuilder()
    base.object(1, b"<< /Type /Catalog /Pages 2 0 R >>")
    base.object(2, b"<< /Type /Pages /Kids [3 0 R] /Count 1 "
                b"/Resources << /Font << /F1 4 0 R >> >> >>")
    base.object(3, b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 5 0 R >>")
    base.object(4, b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
    base.stream_object(5, b"BT /F1 12 Tf 100 700 Td (Incrementally saved PDF) Tj ET")
    info = (
        b"<< /Title (Incremental PDF) /Author (DocuTrace Test Author) "
        b"/Subject (test corpus) /Creator (make_corpus.py) /Producer (DocuTrace) "
        b"/CreationDate (" + _CREATION.encode() + b") "
        b"/ModDate (" + _MOD_LATER.encode() + b") >>"
    )
    base.object(6, info)
    base_bytes = base.finish()

    base_xref_offset = base_bytes.rfind(b"xref\n")
    edited_info = (
        b"<< /Title (Edited via incremental save) /Author (Editor) "
        b"/Subject (metadata changed in second revision) /Creator (make_corpus.py) "
        b"/Producer (DocuTrace) "
        b"/CreationDate (" + _CREATION.encode() + b") "
        b"/ModDate (" + _MOD_EARLIER.encode() + b") >>"
    )
    return _append_incremental(base_bytes, base_xref_offset, {7: edited_info}, size=8)


def make_pdf_annot_link() -> bytes:
    """PDF with a Link annotation pointing to http://example.invalid.

    Expected result: content finding - an external link is present.  A link
    deserves attention but is not automatically malicious.
    """
    b = _PdfBuilder()
    b.object(1, b"<< /Type /Catalog /Pages 2 0 R >>")
    b.object(2, b"<< /Type /Pages /Kids [3 0 R] /Count 1 "
                b"/Resources << /Font << /F1 4 0 R >> >> >>")
    b.object(3, b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
                b"/Contents 5 0 R /Annots [7 0 R] >>")
    b.object(4, b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
    b.stream_object(5, b"BT /F1 12 Tf 100 700 Td (PDF with link annotation) Tj ET")
    info = (
        b"<< /Title (Link annotation PDF) /Author (DocuTrace Test Author) "
        b"/Subject (test corpus) /Creator (make_corpus.py) /Producer (DocuTrace) "
        b"/CreationDate (" + _CREATION.encode() + b") "
        b"/ModDate (" + _MOD_LATER.encode() + b") >>"
    )
    b.object(6, info)
    b.object(7, b"<< /Type /Annot /Subtype /Link /Rect [100 700 200 740] "
                b"/A << /S /URI /URI http://example.invalid >> >>")
    return b.finish()


def make_pdf_js() -> bytes:
    """PDF with a JavaScript OpenAction: app.alert(...) text only.

    Expected result: content finding - a script action is present.  The script
    is never executed here; a script action deserves attention but is not
    automatically malicious.
    """
    b = _PdfBuilder()
    b.object(1, b"<< /Type /Catalog /Pages 2 0 R /OpenAction << /S /JavaScript "
                b"/JS (app.alert('DocuTrace test: harmless JavaScript action')) >> >>")
    b.object(2, b"<< /Type /Pages /Kids [3 0 R] /Count 1 "
                b"/Resources << /Font << /F1 4 0 R >> >> >>")
    b.object(3, b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 5 0 R >>")
    b.object(4, b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
    b.stream_object(5, b"BT /F1 12 Tf 100 700 Td (PDF with JavaScript action) Tj ET")
    info = (
        b"<< /Title (JavaScript PDF) /Author (DocuTrace Test Author) "
        b"/Subject (test corpus) /Creator (make_corpus.py) /Producer (DocuTrace) "
        b"/CreationDate (" + _CREATION.encode() + b") "
        b"/ModDate (" + _MOD_LATER.encode() + b") >>"
    )
    b.object(6, info)
    return b.finish()


def make_pdf_embedded() -> bytes:
    """PDF with an embedded file (test.txt) in /EmbeddedFiles.

    Expected result: content finding - an embedded file is present.  An
    embedded file deserves attention but is not automatically malicious.
    """
    b = _PdfBuilder()
    b.object(1, b"<< /Type /Catalog /Pages 2 0 R "
                b"/Names << /EmbeddedFiles << /Names [(test.txt) 7 0 R] >> >> >>")
    b.object(2, b"<< /Type /Pages /Kids [3 0 R] /Count 1 "
                b"/Resources << /Font << /F1 4 0 R >> >> >>")
    b.object(3, b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 5 0 R >>")
    b.object(4, b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
    b.stream_object(5, b"BT /F1 12 Tf 100 700 Td (PDF with embedded file) Tj ET")
    info = (
        b"<< /Title (Embedded file PDF) /Author (DocuTrace Test Author) "
        b"/Subject (test corpus) /Creator (make_corpus.py) /Producer (DocuTrace) "
        b"/CreationDate (" + _CREATION.encode() + b") "
        b"/ModDate (" + _MOD_LATER.encode() + b") >>"
    )
    b.object(6, info)
    b.object(7, b"<< /Type /Filespec /F (test.txt) "
                b"/Desc (Embedded test text file) /EF << /F 8 0 R >> >>")
    b.stream_object(8, b"This is an embedded test file (test.txt) created by make_corpus.py.\n")
    return b.finish()


# ---------------------------------------------------------------------------
# DOCX corpus files (a DOCX is just a ZIP of XML parts - standard library only)
# ---------------------------------------------------------------------------

_DOCX_CONTENT_TYPES = (
    b'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
    b'<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
    b'<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
    b'<Default Extension="xml" ContentType="application/xml"/>'
    b'<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>'
    b'<Override PartName="/word/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.styles+xml"/>'
    b'<Override PartName="/word/settings.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.settings+xml"/>'
    b'<Override PartName="/docProps/core.xml" ContentType="application/vnd.openxmlformats-package.core-properties+xml"/>'
    b'</Types>'
)

_DOCX_RELS = (
    b'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
    b'<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
    b'<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>'
    b'<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/docProps/core" Target="docProps/core.xml"/>'
    b'</Relationships>'
)

_DOCX_DOC_RELS_CLEAN = (
    b'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
    b'<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
    b'<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>'
    b'</Relationships>'
)

_DOCX_STYLES = (
    b'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
    b'<w:styles xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"/>'
)

_DOCX_SETTINGS_CLEAN = (
    b'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
    b'<w:settings xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"/>'
)

_DOCX_DOCUMENT_CLEAN = (
    b'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
    b'<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
    b'<w:body><w:p><w:r><w:t>Clean DocuTrace test document.</w:t></w:r></w:p></w:body>'
    b'</w:document>'
)


def _core_xml(created: str, modified: str, author: str, last_modified_by: str) -> bytes:
    """docProps/core.xml - DOCX core metadata. Dates here are editable."""
    return (
        b'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        b'<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties"'
        b' xmlns:dc="http://purl.org/dc/elements/1.1/"'
        b' xmlns:dcterms="http://purl.org/dc/terms/"'
        b' xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">'
        b'<dc:title>DocuTrace test document</dc:title>'
        b'<dc:creator>' + author.encode() + b'</dc:creator>'
        b'<dcterms:created xsi:type="dcterms:W3CDTF">' + created.encode() + b'</dcterms:created>'
        b'<dcterms:modified xsi:type="dcterms:W3CDTF">' + modified.encode() + b'</dcterms:modified>'
        b'<dc:lastModifiedBy>' + last_modified_by.encode() + b'</dc:lastModifiedBy>'
        b'</cp:coreProperties>'
    )


def _write_docx(path: Path, parts: dict[str, bytes]) -> None:
    """Write a dict of part-name -> bytes as a .docx ZIP (deflated)."""
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, data in parts.items():
            zf.writestr(name, data)


def make_clean_docx() -> bytes:
    """A valid, boring DOCX: one paragraph, consistent metadata, no extras.

    Expected result: no suspicious findings (metadata only, info level).
    """
    parts = {
        "[Content_Types].xml": _DOCX_CONTENT_TYPES,
        "_rels/.rels": _DOCX_RELS,
        "word/document.xml": _DOCX_DOCUMENT_CLEAN,
        "word/_rels/document.xml.rels": _DOCX_DOC_RELS_CLEAN,
        "word/styles.xml": _DOCX_STYLES,
        "word/settings.xml": _DOCX_SETTINGS_CLEAN,
        "docProps/core.xml": _core_xml("2024-06-01T12:00:00Z", "2024-06-02T12:00:00Z", "DocuTrace Author", "DocuTrace Author"),
    }
    _write_docx(CORPUS_DIR / "clean.docx", parts)
    return b""


def make_docx_meta() -> bytes:
    """DOCX with edited core.xml: modified date earlier than created date.

    Expected result: metadata finding - core properties edited / dates
    inconsistent.  Edited metadata does NOT prove the content was altered.
    """
    parts = {
        "[Content_Types].xml": _DOCX_CONTENT_TYPES,
        "_rels/.rels": _DOCX_RELS,
        "word/document.xml": _DOCX_DOCUMENT_CLEAN,
        "word/_rels/document.xml.rels": _DOCX_DOC_RELS_CLEAN,
        "word/styles.xml": _DOCX_STYLES,
        "word/settings.xml": _DOCX_SETTINGS_CLEAN,
        "docProps/core.xml": _core_xml("2024-06-01T12:00:00Z", "2024-01-01T09:00:00Z", "DocuTrace Author", "Editor"),
    }
    _write_docx(CORPUS_DIR / "docx_meta.docx", parts)
    return b""


def make_docx_tracked() -> bytes:
    """DOCX with tracked changes (insertions/deletions) in the document.

    Expected result: content/info finding - revision marks are present;
    the document has been collaboratively edited.
    """
    document = (
        b'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        b'<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
        b'<w:body>'
        b'<w:p><w:r><w:t>Original sentence. </w:t></w:r>'
        b'<w:r><w:del w:id="0" w:author="Reviewer" w:date="2024-01-01T10:00:00Z">'
        b'<w:r><w:t>deleted text</w:t></w:r></w:del></w:r>'
        b'<w:r><w:ins w:id="1" w:author="Reviewer" w:date="2024-01-02T10:00:00Z">'
        b'<w:r><w:t>inserted text</w:t></w:r></w:ins></w:r>'
        b'</w:p></w:body></w:document>'
    )
    settings = (
        b'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        b'<w:settings xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
        b'<w:trackChanges/>'
        b'</w:settings>'
    )
    parts = {
        "[Content_Types].xml": _DOCX_CONTENT_TYPES,
        "_rels/.rels": _DOCX_RELS,
        "word/document.xml": document,
        "word/_rels/document.xml.rels": _DOCX_DOC_RELS_CLEAN,
        "word/styles.xml": _DOCX_STYLES,
        "word/settings.xml": settings,
        "docProps/core.xml": _core_xml("2024-06-01T12:00:00Z", "2024-06-02T12:00:00Z", "Reviewer", "Reviewer"),
    }
    _write_docx(CORPUS_DIR / "docx_tracked.docx", parts)
    return b""


def make_docx_comments() -> bytes:
    """DOCX with a comment range and a comments.xml part.

    Expected result: content/info finding - comments are present.
    """
    document = (
        b'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        b'<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
        b'<w:body>'
        b'<w:p><w:r><w:commentRangeStart w:id="0"/></w:r>'
        b'<w:r><w:t>commented sentence</w:t></w:r>'
        b'<w:r><w:commentRangeEnd w:id="0"/></w:r>'
        b'<w:r><w:commentReference w:id="0"/></w:r>'
        b'</w:p></w:body></w:document>'
    )
    comments = (
        b'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        b'<w:comments xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
        b'<w:comment w:id="0" w:author="Reviewer" w:date="2024-01-01T10:00:00Z">'
        b'<w:p><w:r><w:t>This is a test comment added by make_corpus.py.</w:t></w:r></w:p>'
        b'</w:comment>'
        b'</w:comments>'
    )
    content_types = (
        _DOCX_CONTENT_TYPES[:-len(b'</Types>')]
        + b'<Override PartName="/word/comments.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.comments+xml"/>'
        + b'</Types>'
    )
    parts = {
        "[Content_Types].xml": content_types,
        "_rels/.rels": _DOCX_RELS,
        "word/document.xml": document,
        "word/_rels/document.xml.rels": _DOCX_DOC_RELS_CLEAN,
        "word/styles.xml": _DOCX_STYLES,
        "word/settings.xml": _DOCX_SETTINGS_CLEAN,
        "docProps/core.xml": _core_xml("2024-06-01T12:00:00Z", "2024-06-02T12:00:00Z", "Reviewer", "Reviewer"),
        "word/comments.xml": comments,
    }
    _write_docx(CORPUS_DIR / "docx_comments.docx", parts)
    return b""


def make_docx_external_rel() -> bytes:
    """DOCX with an external relationship to http://example.invalid.

    Expected result: content finding - an external relationship/link is present.
    An external link deserves attention but is not automatically malicious.
    """
    document = (
        b'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        b'<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"'
        b' xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
        b'<w:body><w:p><w:r><w:t>Click here: </w:t></w:r>'
        b'<w:hyperlink r:id="rExt"><w:r><w:t>http://example.invalid</w:t></w:r></w:hyperlink>'
        b'</w:p></w:body></w:document>'
    )
    doc_rels = (
        b'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        b'<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        b'<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>'
        b'<Relationship Id="rExt" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink"'
        b' Target="http://example.invalid" TargetMode="External"/>'
        b'</Relationships>'
    )
    parts = {
        "[Content_Types].xml": _DOCX_CONTENT_TYPES,
        "_rels/.rels": _DOCX_RELS,
        "word/document.xml": document,
        "word/_rels/document.xml.rels": doc_rels,
        "word/styles.xml": _DOCX_STYLES,
        "word/settings.xml": _DOCX_SETTINGS_CLEAN,
        "docProps/core.xml": _core_xml("2024-06-01T12:00:00Z", "2024-06-02T12:00:00Z", "DocuTrace Author", "DocuTrace Author"),
    }
    _write_docx(CORPUS_DIR / "docx_external_rel.docx", parts)
    return b""


def make_docx_vba_stub() -> bytes:
    """DOCX with a word/vbaProject.bin part containing dummy, labelled bytes.

    Expected result: content finding - a VBA part is present.  The bytes are a
    clearly-labelled stub ("DOCUTRACE VBA STUB - DUMMY BYTES"), not a real
    macro.  A VBA part deserves attention but is not automatically malicious.
    """
    stub = b"DOCUTRACE VBA STUB - DUMMY BYTES ONLY - NOT A REAL MACRO - generated by make_corpus.py\n" * 4
    content_types = (
        _DOCX_CONTENT_TYPES[:-len(b'</Types>')]
        + b'<Override PartName="/word/vbaProject.bin" ContentType="application/octet-stream"/>'
        + b'</Types>'
    )
    parts = {
        "[Content_Types].xml": content_types,
        "_rels/.rels": _DOCX_RELS,
        "word/document.xml": _DOCX_DOCUMENT_CLEAN,
        "word/_rels/document.xml.rels": _DOCX_DOC_RELS_CLEAN,
        "word/styles.xml": _DOCX_STYLES,
        "word/settings.xml": _DOCX_SETTINGS_CLEAN,
        "docProps/core.xml": _core_xml("2024-06-01T12:00:00Z", "2024-06-02T12:00:00Z", "DocuTrace Author", "DocuTrace Author"),
        "word/vbaProject.bin": stub,
    }
    _write_docx(CORPUS_DIR / "docx_vba_stub.docx", parts)
    return b""


def make_zipbomb_small_docx() -> bytes:
    """.docx-named ZIP with highly compressible content (zip bomb for limit tests).

    On disk it is only a few KB, but one entry expands to ~1 MB, giving a very
    high uncompressed/compressed ratio.  Used ONLY to test validator limits.
    Not malicious, never extracted to disk by the analyzers.
    """
    content_types = (
        _DOCX_CONTENT_TYPES[:-len(b'</Types>')]
        + b'<Default Extension="bin" ContentType="application/octet-stream"/>'
        + b'</Types>'
    )
    bomb = b"A" * 1_000_000          # deflates to roughly 1 KB
    parts = {
        "[Content_Types].xml": content_types,
        "_rels/.rels": _DOCX_RELS,
        "word/document.xml": _DOCX_DOCUMENT_CLEAN,
        "word/_rels/document.xml.rels": _DOCX_DOC_RELS_CLEAN,
        "word/styles.xml": _DOCX_STYLES,
        "word/settings.xml": _DOCX_SETTINGS_CLEAN,
        "docProps/core.xml": _core_xml("2024-06-01T12:00:00Z", "2024-06-02T12:00:00Z", "Test", "Test"),
        "word/bomb.bin": bomb,
    }
    _write_docx(CORPUS_DIR / "zipbomb_small.docx", parts)
    return b""


# ---------------------------------------------------------------------------
# Image corpus files
# ---------------------------------------------------------------------------

def make_photo_exif() -> None:
    """JPEG with EXIF: camera make/model, dates, Software field, GPS coords.

    Expected result: findings - GPS present (low, privacy note), Software
    names an editing tool (info/low, editable, does not prove alteration),
    dimensions reported.
    """
    im = Image.new("RGB", (400, 300), color=(70, 130, 180))
    exif = Image.Exif()
    exif[0x010F] = "DocuTrace Cam"          # Make
    exif[0x0110] = "DT-100"                 # Model
    exif[0x0132] = "2024:03:15 09:30:00"    # DateTime
    exif[0x0131] = "DocuTrace Test Suite"   # Software (editable!)
    gps = exif.get_ifd(0x8825)              # GPS IFD
    gps[0x0001] = "N"
    gps[0x0002] = [37.75, 45.5, 30.0]       # Latitude
    gps[0x0003] = "W"
    gps[0x0004] = [122.5, 25.0, 15.0]       # Longitude
    gps[0x0006] = 0                         # Altitude (sea level)
    im.save(CORPUS_DIR / "photo_exif.jpg", "JPEG", quality=95, exif=exif.tobytes())


def make_photo_stripped() -> None:
    """JPEG saved without EXIF (simulates a screenshot / messaging-app export).

    Expected result: info - no EXIF metadata.  Note: missing metadata is NOT
    proof of tampering; apps strip it routinely.
    """
    im = Image.new("RGB", (400, 300), color=(200, 100, 100))
    im.save(CORPUS_DIR / "photo_stripped.jpg", "JPEG", quality=95)


def make_png_text() -> None:
    """PNG with tEXt chunks (metadata) hand-written chunk by chunk.

    Expected result: info - lists chunk types and tEXt/iTXt/zTXt/eXIf content,
    plus dimensions from IHDR.
    """
    width, height = 100, 100
    # Scanlines: filter byte 0 + solid red RGB pixels.
    scanlines = b"".join(b"\x00" + b"\xff\x00\x00" * width for _ in range(height))
    idat = zlib.compress(scanlines, 6)

    def chunk(ctype: str, data: bytes) -> bytes:
        c = ctype.encode()
        crc = zlib.crc32(c + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + c + data + struct.pack(">I", crc)

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)  # 8-bit RGB
    parts = [
        b"\x89PNG\r\n\x1a\n",
        chunk("IHDR", ihdr),
        chunk("tEXt", b"DocuTrace\x00Generated by the DocuTrace test corpus"),
        chunk("tEXt", b"Software\x00Test PNG generator (editable metadata)"),
        chunk("IDAT", idat),
        chunk("IEND", b""),
    ]
    with open(CORPUS_DIR / "png_text.png", "wb") as fh:
        fh.write(b"".join(parts))


def make_mismatch_png_as_pdf() -> None:
    """A valid PNG file saved with a .pdf extension (extension mismatch).

    Expected result: info finding - file extension (.pdf) does not match
    actual content (PNG).  Extension is user-controlled, never trusted.
    """
    # Reuse the png_text.png bytes: build them in memory then write as .pdf.
    width, height = 100, 100
    scanlines = b"".join(b"\x00" + b"\xff\x00\x00" * width for _ in range(height))
    idat = zlib.compress(scanlines, 6)

    def chunk(ctype: str, data: bytes) -> bytes:
        c = ctype.encode()
        crc = zlib.crc32(c + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + c + data + struct.pack(">I", crc)

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    parts = [
        b"\x89PNG\r\n\x1a\n",
        chunk("IHDR", ihdr),
        chunk("tEXt", b"Mismatch\x00PNG pretending to be PDF"),
        chunk("IDAT", idat),
        chunk("IEND", b""),
    ]
    with open(CORPUS_DIR / "mismatch_png_as_pdf.pdf", "wb") as fh:
        fh.write(b"".join(parts))


# ---------------------------------------------------------------------------
# Manifest
# ---------------------------------------------------------------------------

MANIFEST_ROWS = [
    # file, how_generated, expected_result
    ("tests/corpus/clean.pdf",
     "Hand-written minimal PDF (standard library). One page, Info dates consistent, no extras.",
     "No suspicious findings; PDF metadata recorded at info level."),
    ("tests/corpus/pdf_meta_edited.pdf",
     "Hand-written PDF. Info dictionary: ModDate earlier than CreationDate.",
     "Metadata finding: dates inconsistent / metadata edited (recorded as info only - dates are editable)."),
    ("tests/corpus/pdf_incremental.pdf",
     "Base PDF plus an appended incremental revision whose Info has ModDate earlier than CreationDate.",
     "Metadata finding: metadata changed via incremental save (final revision wins for readers)."),
    ("tests/corpus/pdf_annot_link.pdf",
     "Hand-written PDF with a Link annotation to http://example.invalid.",
     "Content finding: external link annotation present (deserves attention, not automatically malicious)."),
    ("tests/corpus/pdf_js.pdf",
     "Hand-written PDF with a JavaScript OpenAction containing app.alert(...) text.",
     "Content finding: script action present (never executed here; deserves attention, not automatically malicious)."),
    ("tests/corpus/pdf_embedded.pdf",
     "Hand-written PDF with /EmbeddedFiles referencing an embedded test.txt stream.",
     "Content finding: embedded file present (deserves attention, not automatically malicious)."),
    ("tests/corpus/clean.docx",
     "ZIP of minimal OOXML parts (standard library). One paragraph, consistent metadata.",
     "No suspicious findings; DOCX metadata recorded at info level."),
    ("tests/corpus/docx_meta.docx",
     "DOCX with edited docProps/core.xml: modified earlier than created.",
     "Metadata finding: core properties edited / dates inconsistent (recorded as info only)."),
    ("tests/corpus/docx_tracked.docx",
     "DOCX with w:trackChanges and w:ins/w:del revision marks.",
     "Content/info finding: tracked changes present (collaborative editing)."),
    ("tests/corpus/docx_comments.docx",
     "DOCX with a comment range plus word/comments.xml.",
     "Content/info finding: comments present in the document."),
    ("tests/corpus/docx_external_rel.docx",
     "DOCX with an external hyperlink relationship to http://example.invalid.",
     "Content finding: external relationship present (deserves attention, not automatically malicious)."),
    ("tests/corpus/docx_vba_stub.docx",
     "DOCX with a word/vbaProject.bin part containing labelled dummy bytes.",
     "Content finding: VBA part present (clearly a stub - not a real macro; deserves attention, not automatically malicious)."),
    ("tests/corpus/photo_exif.jpg",
     "JPEG created with Pillow, EXIF set via Image.getexif() (make, model, dates, Software, GPS).",
     "Findings: GPS present (low, privacy - location shared), Software names editing tool (info/low - editable), dimensions reported."),
    ("tests/corpus/photo_stripped.jpg",
     "JPEG created with Pillow and saved without any EXIF.",
     "Info: no EXIF metadata (not proof of tampering - apps/screenshot tools strip it)."),
    ("tests/corpus/png_text.png",
     "PNG hand-written chunk by chunk: signature, IHDR, two tEXt chunks, IDAT, IEND.",
     "Info: chunk types listed; tEXt metadata read; dimensions from IHDR."),
    ("tests/corpus/mismatch_png_as_pdf.pdf",
     "Valid PNG bytes saved with a .pdf extension.",
     "Info: extension (.pdf) does not match actual content (PNG) - extension never trusted."),
    ("tests/corpus/zipbomb_small.docx",
     ".docx-named ZIP with one 1 MB entry of 'A's (deflates to ~1 KB).",
     "Validator-limit test only: very high uncompressed/compressed ratio, tiny on disk. Not for analyzer findings."),
]


def write_manifest() -> None:
    """Write tests/manifest.csv. actual_result and passed stay empty until a real run."""
    header = "file,how_generated,expected_result,actual_result,passed,notes\n"
    lines = [header]
    for file, how, expected in MANIFEST_ROWS:
        # CSV-quote fields that contain commas.
        def q(s: str) -> str:
            return '"' + s.replace('"', '""') + '"' if ("," in s or '"' in s or "\n" in s) else s
        lines.append(f"{q(file)},{q(how)},{q(expected)},,,\n")
    MANIFEST_PATH.write_text("".join(lines), encoding="utf-8")


# ---------------------------------------------------------------------------
# Verification
# ---------------------------------------------------------------------------

def verify_corpus() -> list[str]:
    """Sanity-check every generated file is well-formed. Returns list of problems."""
    problems: list[str] = []

    def check(condition: bool, msg: str) -> None:
        if not condition:
            problems.append(msg)

    from PIL import Image as PilImage  # local import to keep top import minimal

    # PDFs
    for name in ["clean.pdf", "pdf_meta_edited.pdf", "pdf_incremental.pdf",
                 "pdf_annot_link.pdf", "pdf_js.pdf", "pdf_embedded.pdf"]:
        data = (CORPUS_DIR / name).read_bytes()
        check(data.startswith(b"%PDF-1.4"), f"{name}: not a PDF (missing header)")
        check(b"%%EOF" in data, f"{name}: missing %%EOF")
        if name == "pdf_incremental.pdf":
            check(data.count(b"%%EOF") == 2, f"{name}: expected 2 %%EOF (base + incremental)")

    # DOCX/ZIP files
    zip_files = ["clean.docx", "docx_meta.docx", "docx_tracked.docx",
                 "docx_comments.docx", "docx_external_rel.docx",
                 "docx_vba_stub.docx", "zipbomb_small.docx"]
    for name in zip_files:
        path = CORPUS_DIR / name
        check(zipfile.is_zipfile(path), f"{name}: not a valid ZIP")
        with zipfile.ZipFile(path) as zf:
            names = set(zf.namelist())
            check("word/document.xml" in names, f"{name}: missing word/document.xml")
            check("docProps/core.xml" in names, f"{name}: missing docProps/core.xml")
    check("word/vbaProject.bin" in set(zipfile.ZipFile(CORPUS_DIR / "docx_vba_stub.docx").namelist()),
          "docx_vba_stub.docx: missing word/vbaProject.bin")
    check("word/comments.xml" in set(zipfile.ZipFile(CORPUS_DIR / "docx_comments.docx").namelist()),
          "docx_comments.docx: missing word/comments.xml")

    # Images
    exif_im = PilImage.open(CORPUS_DIR / "photo_exif.jpg")
    check(exif_im.format == "JPEG", "photo_exif.jpg: not a JPEG")
    check(len(exif_im.getexif()) > 0, "photo_exif.jpg: expected EXIF data")
    gps = exif_im.getexif().get_ifd(0x8825)
    check(len(gps) > 0, "photo_exif.jpg: expected GPS IFD")

    stripped_im = PilImage.open(CORPUS_DIR / "photo_stripped.jpg")
    check(stripped_im.format == "JPEG", "photo_stripped.jpg: not a JPEG")
    check(len(stripped_im.getexif()) == 0, "photo_stripped.jpg: expected no EXIF")

    png_im = PilImage.open(CORPUS_DIR / "png_text.png")
    check(png_im.format == "PNG", "png_text.png: not a PNG")
    check(png_im.size == (100, 100), f"png_text.png: expected 100x100, got {png_im.size}")

    mismatch_im = PilImage.open(CORPUS_DIR / "mismatch_png_as_pdf.pdf")
    check(mismatch_im.format == "PNG", "mismatch_png_as_pdf.pdf: content is not PNG")
    check(mismatch_im.size == (100, 100), "mismatch_png_as_pdf.pdf: expected 100x100")

    # zip bomb: small on disk, big content
    zb = CORPUS_DIR / "zipbomb_small.docx"
    check(zb.stat().st_size < 20_000, "zipbomb_small.docx: expected to be tiny on disk")
    with zipfile.ZipFile(zb) as zf:
        bomb = [n for n in zf.namelist() if n.endswith("bomb.bin")]
        check(len(bomb) == 1, "zipbomb_small.docx: expected one bomb.bin entry")
        if bomb:
            check(len(zf.read(bomb[0])) == 1_000_000, "zipbomb_small.docx: bomb entry should expand to 1 MB")

    return problems


def main() -> None:
    CORPUS_DIR.mkdir(parents=True, exist_ok=True)

    (CORPUS_DIR / "clean.pdf").write_bytes(make_clean_pdf())
    (CORPUS_DIR / "pdf_meta_edited.pdf").write_bytes(make_pdf_meta_edited())
    (CORPUS_DIR / "pdf_incremental.pdf").write_bytes(make_pdf_incremental())
    (CORPUS_DIR / "pdf_annot_link.pdf").write_bytes(make_pdf_annot_link())
    (CORPUS_DIR / "pdf_js.pdf").write_bytes(make_pdf_js())
    (CORPUS_DIR / "pdf_embedded.pdf").write_bytes(make_pdf_embedded())

    make_clean_docx()
    make_docx_meta()
    make_docx_tracked()
    make_docx_comments()
    make_docx_external_rel()
    make_docx_vba_stub()
    make_zipbomb_small_docx()

    make_photo_exif()
    make_photo_stripped()
    make_png_text()
    make_mismatch_png_as_pdf()

    write_manifest()

    problems = verify_corpus()
    print(f"Generated {len(MANIFEST_ROWS)} corpus files in {CORPUS_DIR}")
    print(f"Manifest written to {MANIFEST_PATH}")
    if problems:
        print("VERIFICATION PROBLEMS:")
        for p in problems:
            print("  -", p)
    else:
        print("Corpus verification: all files well-formed.")


if __name__ == "__main__":
    main()
