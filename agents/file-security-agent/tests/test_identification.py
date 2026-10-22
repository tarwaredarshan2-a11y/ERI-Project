"""
tests/test_identification.py
Unit tests for file identification, magic byte extraction, and extension spoofing detection.
"""
from engines.identification import detect_file_type, calculate_hashes


def test_hash_calculation():
    sample = b"Test Content for ERI Hashing"
    hashes = calculate_hashes(sample)
    assert "md5" in hashes
    assert "sha1" in hashes
    assert "sha256" in hashes
    assert len(hashes["sha256"]) == 64
    assert len(hashes["md5"]) == 32


def test_pe_magic_identification():
    pe_bytes = b"MZ\x90\x00" + b"\x00" * 60
    res = detect_file_type(pe_bytes, "sample.exe")
    assert res["format"] == "pe"
    assert res["is_spoofed"] is False


def test_pdf_magic_identification():
    pdf_bytes = b"%PDF-1.7\n%obj"
    res = detect_file_type(pdf_bytes, "document.pdf")
    assert res["format"] == "pdf"
    assert res["is_spoofed"] is False


def test_extension_spoofing_pe_as_pdf():
    # PE executable disguised as PDF (MITRE T1036)
    spoofed_bytes = b"MZ\x90\x00" + b"\x00" * 100
    res = detect_file_type(spoofed_bytes, "quarterly_report.pdf")
    assert res["format"] == "pe"
    assert res["is_spoofed"] is True


def test_png_magic_identification():
    png_bytes = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR"
    res = detect_file_type(png_bytes, "photo.png")
    assert res["format"] == "png"
    assert res["is_spoofed"] is False


def test_jpg_magic_identification():
    jpg_bytes = b"\xff\xd8\xff\xe0\x00\x10JFIF"
    res = detect_file_type(jpg_bytes, "picture.jpg")
    assert res["format"] == "jpg"
    assert res["is_spoofed"] is False


def test_mp4_magic_identification():
    mp4_bytes = b"\x00\x00\x00\x18ftypmp42" + b"\x00" * 40
    res = detect_file_type(mp4_bytes, "video.mp4")
    assert res["format"] == "mp4"
    assert res["is_spoofed"] is False


def test_mp3_magic_identification():
    mp3_bytes = b"ID3\x04\x00\x00\x00\x00\x00\x20" + b"\x00" * 50
    res = detect_file_type(mp3_bytes, "audio.mp3")
    assert res["format"] == "mp3"
    assert res["is_spoofed"] is False


def test_empty_file_handling():
    res = detect_file_type(b"", "empty.bin")
    assert res["format"] == "empty"
    assert res["is_spoofed"] is False
