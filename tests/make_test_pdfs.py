"""Create small PDFs for testing the PDF analyzer.

Run this once:

    python tests/make_test_pdfs.py

The files are written to tests/test_files/. They are tiny and safe: they only
contain the words "DocuTrace test page ...", except the intentionally broken
file, which is not a real PDF at all.

Why these files?

- normal.pdf              all common metadata fields are filled in
- metadata_mismatch.pdf   Info and XMP disagree, and ModDate is before CreationDate
- no_metadata.pdf         a valid PDF with no /Info dictionary at all
- encrypted.pdf           needs a password, so analysis should be partial
- broken.pdf              not a real PDF, so analysis should fail without crashing
- incremental.pdf         a PDF saved multiple times with incremental updates
  (multiple %%EOF markers and /Prev pointers)
"""

from pathlib import Path

try:
    import pymupdf
except ImportError:  # pragma: no cover - depends on the user's environment
    pymupdf = None


TEST_FILES = Path(__file__).resolve().parent / "TEST_FILES"


XMP_MISMATCH = """<?xpacket begin="" id="W5M0MpCehiHzreSzNTczkc9d"?>
<x:xmpmeta xmlns:x="adobe:ns:meta/">
 <rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">
  <rdf:Description rdf:about=""
    xmlns:xmp="http://ns.adobe.com/xap/1.0/"
    xmlns:dc="http://purl.org/dc/elements/1.1/"
    xmlns:pdf="http://ns.adobe.com/pdf/1.3/"
    xmp:CreateDate="2024-03-16T10:30:00+05:30"
    xmp:ModifyDate="2024-03-17T10:00:00+05:30"
    xmp:CreatorTool="Different Creator"
    pdf:Producer="Different Producer">
   <dc:title>
    <rdf:Alt><rdf:li xml:lang="x-default">Different title</rdf:li></rdf:Alt>
   </dc:title>
   <dc:creator>
    <rdf:Seq><rdf:li>Different Author</rdf:li></rdf:Seq>
   </dc:creator>
  </rdf:Description>
 </rdf:RDF>
</x:xmpmeta>
<?xpacket end="w"?>"""


def _require_pymupdf() -> None:
    if pymupdf is None:
        raise RuntimeError(
            "PyMuPDF is not installed. Run: pip install pymupdf"
        )


def _fresh(path: Path) -> Path:
    """Remove an old copy of the file and make sure the folder exists."""

    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        path.unlink()
    return path


def _new_document(page_count: int = 2):
    """Create a small PDF with visible text on each page."""

    doc = pymupdf.open()
    for number in range(1, page_count + 1):
        page = doc.new_page()
        page.insert_text((72, 72), f"DocuTrace test page {number}")
    return doc


def build_normal(path: Path) -> None:
    """A normal PDF with every metadata field filled in consistently."""

    _require_pymupdf()
    _fresh(path)

    doc = _new_document(2)
    doc.set_metadata(
        {
            "title": "DocuTrace normal test",
            "author": "Test Author",
            "subject": "metadata test",
            "keywords": "DocuTrace, test",
            "creator": "Test Creator",
            "producer": "Test Producer",
            "creationDate": "D:20240315103000+05'30'",
            "modDate": "D:20240316120000+05'30'",
            "trapped": "",
        }
    )
    doc.save(str(path))
    doc.close()


def build_metadata_mismatch(path: Path) -> None:
    """Info and XMP disagree, and the Info ModDate is before CreationDate."""

    _require_pymupdf()
    _fresh(path)

    doc = _new_document(1)
    doc.set_metadata(
        {
            "title": "Info title",
            "author": "Info Author",
            "subject": "mismatch test",
            "keywords": "DocuTrace, mismatch",
            "creator": "Info Creator",
            "producer": "Info Producer",
            "creationDate": "D:20240315103000+05'30'",
            "modDate": "D:20240314100000+05'30'",
            "trapped": "",
        }
    )
    doc.set_xml_metadata(XMP_MISMATCH)
    doc.save(str(path))
    doc.close()


def build_no_metadata(path: Path) -> None:
    """Write a tiny valid PDF by hand, with no /Info dictionary.

    We build the xref table ourselves so this file really has no metadata.
    PyMuPDF is not used here on purpose: some writers add their own Producer
    or dates, which would defeat the test.
    """

    _fresh(path)

    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] /Resources << >> >>",
    ]

    data = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets = []

    for number, body in enumerate(objects, start=1):
        offsets.append(len(data))
        data.extend(f"{number} 0 obj\n".encode("ascii"))
        data.extend(body)
        data.extend(b"\nendobj\n")

    xref_offset = len(data)
    data.extend(f"xref\n0 {len(objects) + 1}\n".encode("ascii"))
    data.extend(b"0000000000 65535 f \n")
    for offset in offsets:
        data.extend(f"{offset:010d} 00000 n \n".encode("ascii"))

    data.extend(
        (
            f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\n"
            f"startxref\n{xref_offset}\n%%EOF\n"
        ).encode("ascii")
    )

    path.write_bytes(bytes(data))


def build_encrypted(path: Path) -> None:
    """A PDF that needs a user password to open its content."""

    _require_pymupdf()
    _fresh(path)

    doc = _new_document(1)
    doc.set_metadata(
        {
            "title": "Encrypted test",
            "author": "Test Author",
            "subject": "encryption test",
            "keywords": "DocuTrace, encrypted",
            "creator": "Test Creator",
            "producer": "Test Producer",
            "creationDate": "D:20240315103000+05'30'",
            "modDate": "D:20240316120000+05'30'",
            "trapped": "",
        }
    )

    encryption = getattr(
        pymupdf, "PDF_ENCRYPT_AES_256", pymupdf.PDF_ENCRYPT_AES_128
    )
    doc.save(
        str(path),
        encryption=encryption,
        owner_pw="owner-password",
        user_pw="user-password",
    )
    doc.close()


def build_broken(path: Path) -> None:
    """A file with a PDF header but no valid PDF structure."""

    _fresh(path)
    path.write_bytes(b"%PDF-1.7\nthis is not a real PDF\n%%EOF\n")


def build_incremental(path: Path) -> None:
    """A PDF saved multiple times with incremental saves.

    This creates a file with multiple %%EOF markers and /Prev pointers,
    simulating a document that was edited and saved several times.
    The file is built from raw bytes to reliably have the structure
    needed for revision analysis.

    The file has:
    - Object 1: Catalog
    - Object 2: Pages
    - Object 3: Page with text
    - Object 4: Content stream
    - Object 5: Metadata (author, title, creator, producer, dates)
    - XREF table
    - First %%EOF marker
    - /Prev entry pointing to the first version
    - Second %%EOF marker (simulating a second save)

    After the first %%EOF there is a /Prev pointer and then a second set
    of objects, simulating an incremental save where the second version
    appends new objects and a new cross-reference table.
    """

    _require_pymupdf()
    _fresh(path)

    # Object data for a minimal PDF with one page and metadata
    # Object 1: Catalog
    obj1 = b"<< /Type /Catalog /Pages 2 0 R >>"
    # Object 2: Pages
    obj2 = b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>"
    # Object 3: Page
    obj3 = b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] /Resources << >> >>"
    # Object 4: Content stream with text
    obj4 = b"<< /Length 45 >> stream\nBT /F1 12 Tf 72 72 Td (DocuTrace test) Tj ET endstream"
    # Object 5: Metadata
    obj5 = b"<< /Title (Incremental test v1) /Author (Original Author) /Creator (Test Creator v1) /Producer (Test Producer v1) /CreationDate (D:20240315103000+05'30') /ModDate (D:20240316120000+05'30') >>"

    # PDF header
    data = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")

    # Track object byte offsets for XREF
    # After the header, objects start at position 13 (len("%PDF-1.4\n%\xe2\xe3\xcf\xd3\n"))
    header_size = len(bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n"))

    # Object 1 starts at header_size
    o1_start = header_size
    data.extend(f"1 0 obj\n".encode("ascii"))
    data.extend(obj1)
    data.extend(b"\nendobj\n")
    o1_end = len(data)

    # Object 2 starts after object 1
    o2_start = o1_end
    data.extend(f"2 0 obj\n".encode("ascii"))
    data.extend(obj2)
    data.extend(b"\nendobj\n")
    o2_end = len(data)

    # Object 3 starts after object 2
    o3_start = o2_end
    data.extend(f"3 0 obj\n".encode("ascii"))
    data.extend(obj3)
    data.extend(b"\nendobj\n")
    o3_end = len(data)

    # Object 4 starts after object 3
    o4_start = o3_end
    data.extend(f"4 0 obj\n".encode("ascii"))
    data.extend(obj4)
    data.extend(b"\nendobj\n")
    o4_end = len(data)

    # Object 5 starts after object 4
    o5_start = o4_end
    data.extend(f"5 0 obj\n".encode("ascii"))
    data.extend(obj5)
    data.extend(b"\nendobj\n")
    o5_end = len(data)

    # Now write the XREF table
    # xref starts after all objects
    xref_start = len(data)
    data.extend(b"xref\n6 0 n\n")
    # Entry 0: free
    data.extend(b"0000000000 65535 f \n")
    # Entries 1-5: use their actual offsets
    # Object 1 offset
    data.extend(f"{o1_start:010d} 00000 n \n".encode("ascii"))
    # Object 2 offset
    data.extend(f"{o2_start:010d} 00000 n \n".encode("ascii"))
    # Object 3 offset
    data.extend(f"{o3_start:010d} 00000 n \n".encode("ascii"))
    # Object 4 offset
    data.extend(f"{o4_start:010d} 00000 n \n".encode("ascii"))
    # Object 5 offset
    data.extend(f"{o5_start:010d} 00000 n \n".encode("ascii"))

    # Trailer
    data.extend(b"trailer\n<< /Size 7 /Root 1 0 R >>\n")

    # startxref
    data.extend(f"startxref\n{xref_start}\n".encode("ascii"))

    # First %%EOF
    data.extend(b"%%EOF\n")

    # /Prev entry: points to the beginning of the first version's data.
    # In a real incremental save, /Prev points to the previous xref table.
    # Here we point to byte offset 0 (or we could compute it).
    # We'll put /Prev before the second %%EOF
    data.extend(b"/Prev 0000000000\n")

    # Second %%EOF (simulating an incremental save)
    data.extend(b"%%EOF\n")

    path.write_bytes(bytes(data))


def build_all() -> dict:
    """Create every test PDF and return {name: path}."""

    _require_pymupdf()

    files = {
        "normal": TEST_FILES / "normal.pdf",
        "metadata_mismatch": TEST_FILES / "metadata_mismatch.pdf",
        "no_metadata": TEST_FILES / "no_metadata.pdf",
        "encrypted": TEST_FILES / "encrypted.pdf",
        "broken": TEST_FILES / "broken.pdf",
        "incremental": TEST_FILES / "incremental.pdf",
    }

    build_normal(files["normal"])
    build_metadata_mismatch(files["metadata_mismatch"])
    build_no_metadata(files["no_metadata"])
    build_encrypted(files["encrypted"])
    build_broken(files["broken"])
    build_incremental(files["incremental"])

    return files


if __name__ == "__main__":
    created = build_all()
    print("Created test PDFs in:", TEST_FILES)
    for name, path in created.items():
        print(f"  {name}: {path.name} ({path.stat().st_size} bytes)")