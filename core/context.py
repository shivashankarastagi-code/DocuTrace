from dataclasses import dataclass

@dataclass
class FileContext:
    path: str               # path of the validated temp copy
    original_name: str      # user's filename (display only, never trusted)
    sha256: str
    detected_format: str    # "pdf", "docx", "jpeg", "png"
    size: int               # bytes
