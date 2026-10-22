"""
tests/test_analyzers.py
Unit tests for the 8 core static forensic analyzers:
PDF, DOCX, ZIP, JPG, PNG, EXE, MP4, MP3.
"""
from engines.pdf_analyzer import analyze_pdf
from engines.doc_analyzer import analyze_office_doc
from engines.archive_analyzer import analyze_archive
from engines.image_analyzer import analyze_image
from engines.media_analyzer import analyze_media
from engines.pe_analyzer import analyze_pe, calculate_entropy


# 1. PDF Analyzer Tests
def test_clean_pdf_analysis():
    clean_pdf = b"%PDF-1.7\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n"
    res = analyze_pdf(clean_pdf, "clean.pdf")
    assert res["is_valid_pdf"] is True
    assert res["is_malicious"] is False
    assert len(res["suspicious_tags"]) == 0


def test_malicious_pdf_analysis():
    malicious_pdf = b"%PDF-1.7\n1 0 obj\n<< /Type /Catalog /OpenAction 2 0 R /JavaScript 3 0 R /Launch (cmd.exe) >>\nendobj\n"
    res = analyze_pdf(malicious_pdf, "exploit.pdf")
    assert res["is_valid_pdf"] is True
    assert res["is_malicious"] is True
    assert len(res["suspicious_tags"]) >= 2


# 2. DOCX / Office Analyzer Tests
def test_clean_docx_analysis():
    # Clean mock DOCX container
    clean_docx = b"PK\x03\x04" + b"[Content_Types].xml" + b"\x00" * 100
    res = analyze_office_doc(clean_docx, "report.docx")
    assert res["is_valid_office"] is True
    assert res["has_vba_macros"] is False
    assert res["is_malicious"] is False


def test_malicious_docx_macro_analysis():
    macro_docx = b"PK\x03\x04 Sub AutoOpen() Shell('powershell.exe -enc ...') End Sub WScript.Shell"
    res = analyze_office_doc(macro_docx, "invoice.docx")
    assert res["is_valid_office"] is True
    assert res["has_vba_macros"] is True
    assert res["is_malicious"] is True


# 3. ZIP Archive Analyzer Tests
def test_clean_zip_archive():
    import io, zipfile
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("document.txt", "Safe text file.")
    res = analyze_archive(buf.getvalue(), "bundle.zip")
    assert res["is_valid_archive"] is True
    assert res["is_malicious"] is False
    assert len(res["executable_payloads"]) == 0


def test_zip_double_extension_evasion():
    import io, zipfile
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("urgent_invoice.pdf.exe", b"MZ\x90\x00")
    res = analyze_archive(buf.getvalue(), "invoice.zip")
    assert res["is_valid_archive"] is True
    assert res["is_malicious"] is True
    assert "urgent_invoice.pdf.exe" in res["double_extension_evasion"]


def test_zip_slip_path_traversal():
    import io, zipfile
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("../../etc/passwd", "root:x:0:0:")
    res = analyze_archive(buf.getvalue(), "slip.zip")
    assert res["is_valid_archive"] is True
    assert res["is_malicious"] is True
    assert len(res["path_traversal_files"]) > 0


# 4. Image Analyzer Tests (PNG & JPG)
def test_clean_png():
    # PNG with IEND and no trailing bytes
    clean_png = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x06\x00\x00\x00\x1f\x15\xc4\x89\x00\x00\x00\x00IEND\xaeB`\x82"
    res = analyze_image(clean_png, "clean.png")
    assert res["is_valid_image"] is True
    assert res["is_malicious"] is False


def test_steganographic_png_trailer():
    # PNG with trailing executable payload appended after IEND
    base_png = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x06\x00\x00\x00\x1f\x15\xc4\x89\x00\x00\x00\x00IEND\xaeB`\x82"
    stego_png = base_png + b"MZ\x90\x00powershell.exe -w hidden -enc JAB..." + b"\x00" * 100
    res = analyze_image(stego_png, "stego.png")
    assert res["is_valid_image"] is True
    assert res["is_malicious"] is True
    assert any(f["category"] == "STEGANOGRAPHY" for f in res["findings"])
    assert any(f["category"] == "EMBEDDED_PAYLOAD" for f in res["findings"])


def test_steganographic_jpeg_trailer():
    # JPEG ending with FF D9 + appended payload
    base_jpg = b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00\xff\xd9"
    stego_jpg = base_jpg + b"powershell.exe -enc ..." + b"\x00" * 100
    res = analyze_image(stego_jpg, "stego.jpg")
    assert res["is_valid_image"] is True
    assert res["is_malicious"] is True
    assert any(f["category"] == "STEGANOGRAPHY" for f in res["findings"])


# 5. PE Executable Analyzer Tests
def test_pe_injection_apis_and_entropy():
    # Simulated PE binary with injection APIs
    pe_data = b"MZ\x90\x00" + b"VirtualAllocEx WriteProcessMemory CreateRemoteThread" + b"\x00" * 200
    res = analyze_pe(pe_data, "stager.exe")
    assert res["is_valid_pe"] is True
    assert res["is_malicious"] is True
    assert len(res["suspicious_apis"]) >= 2


def test_entropy_calculation():
    # Uniform data = 0.0 entropy
    zero_entropy = calculate_entropy(b"\x00" * 1000)
    assert zero_entropy == 0.0
    # Random byte distribution = high entropy
    import os
    random_data = os.urandom(1000)
    random_entropy = calculate_entropy(random_data)
    assert random_entropy > 7.0


# 6. Media Analyzer Tests (MP4 & MP3)
def test_clean_mp4_container():
    # Valid MP4 with ftyp and moov atom
    mp4_data = b"\x00\x00\x00\x18ftypmp42\x00\x00\x00\x00isommp42\x00\x00\x00\x0emoovSafeData\x00\x00\x00\x0emdatMediaStream"
    res = analyze_media(mp4_data, "clip.mp4")
    assert res["is_valid_media"] is True
    assert res["is_malicious"] is False


def test_mp4_with_embedded_shellcode():
    mp4_data = b"\x00\x00\x00\x18ftypmp42\x00\x00\x00\x00isommp42" + b"powershell.exe -w hidden MZ\x90\x00" + b"\x00" * 100
    res = analyze_media(mp4_data, "exploit.mp4")
    assert res["is_valid_media"] is True
    assert res["is_malicious"] is True
    assert any(f["category"] in ["EMBEDDED_SCRIPT", "EMBEDDED_EXECUTABLE"] for f in res["findings"])


def test_mp3_with_injection_apis():
    mp3_data = b"ID3\x04\x00\x00\x00\x00\x00\x20VirtualAlloc CreateRemoteThread" + b"\x00" * 100
    res = analyze_media(mp3_data, "audio.mp3")
    assert res["is_valid_media"] is True
    assert res["is_malicious"] is True
    assert any(f["category"] == "EMBEDDED_CODE" for f in res["findings"])
