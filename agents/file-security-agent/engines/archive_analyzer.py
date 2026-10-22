"""
engines/archive_analyzer.py
Static in-memory archive inspection: detects Zip Slip path traversal,
double-extension evasion, nested archives, executable droppers, and zip bomb heuristics.
"""
import io
import zipfile
from typing import Dict, Any, List

EXECUTABLE_EXTENSIONS = (
    ".exe", ".dll", ".bat", ".ps1", ".vbs", ".js", ".scr",
    ".cmd", ".pif", ".hta", ".cpl", ".wsf", ".msi", ".jar"
)

DECEPTIVE_DOUBLE_EXTENSIONS = (
    ".pdf.exe", ".docx.exe", ".xlsx.exe", ".txt.exe", ".jpg.exe",
    ".png.exe", ".doc.exe", ".xls.exe", ".pdf.scr", ".doc.vbs",
    ".pdf.bat", ".jpg.js"
)

NESTED_ARCHIVE_EXTENSIONS = (".zip", ".rar", ".7z", ".iso", ".tar", ".gz")


def analyze_archive(file_bytes: bytes, filename: str = "archive.zip") -> Dict[str, Any]:
    is_zip = file_bytes.startswith(b"PK\x03\x04")
    contained_files: List[str] = []
    executable_payloads: List[str] = []
    double_extension_files: List[str] = []
    path_traversal_files: List[str] = []
    nested_archives: List[str] = []
    is_zip_bomb = False
    parse_error = None

    if is_zip:
        try:
            with zipfile.ZipFile(io.BytesIO(file_bytes)) as z:
                total_uncompressed = 0
                total_compressed = len(file_bytes)

                for info in z.infolist():
                    name = info.filename
                    contained_files.append(name)
                    name_lower = name.lower()

                    # 1. Path traversal check (Zip Slip)
                    if ".." in name or name.startswith("/") or name.startswith("\\"):
                        path_traversal_files.append(name)

                    # 2. Executable payload detection
                    if any(name_lower.endswith(ext) for ext in EXECUTABLE_EXTENSIONS):
                        executable_payloads.append(name)

                    # 3. Double-extension spoofing detection
                    if any(name_lower.endswith(ext) for ext in DECEPTIVE_DOUBLE_EXTENSIONS):
                        double_extension_files.append(name)

                    # 4. Nested archive detection
                    if any(name_lower.endswith(ext) for ext in NESTED_ARCHIVE_EXTENSIONS):
                        nested_archives.append(name)

                    total_uncompressed += info.file_size

                # 5. Zip bomb heuristic
                if total_compressed > 0:
                    ratio = total_uncompressed / total_compressed
                    if ratio > 100.0 and total_uncompressed > 50 * 1024 * 1024:
                        is_zip_bomb = True

        except Exception as e:
            parse_error = str(e)
            contained_files = [f"Extraction Error: {parse_error}"]

    is_malicious = (
        len(double_extension_files) > 0 or
        len(path_traversal_files) > 0 or
        len(executable_payloads) > 0 or
        is_zip_bomb
    )

    return {
        "is_valid_archive": is_zip,
        "format": "ZIP Compressed Archive",
        "file_count": len(contained_files),
        "contained_files": contained_files[:20],
        "executable_payloads": executable_payloads,
        "double_extension_evasion": double_extension_files,
        "path_traversal_files": path_traversal_files,
        "nested_archives": nested_archives,
        "is_zip_bomb": is_zip_bomb,
        "parse_error": parse_error,
        "is_malicious": is_malicious
    }
