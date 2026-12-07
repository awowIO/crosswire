"""Presentation boundaries for peer-controlled text. Signed bytes stay intact."""
import re
import unicodedata

PEER = "peer_data_only"
OPERATOR = "operator_verified"

# ECMA-48 CSI and control strings, including 8-bit introducers and unterminated strings.
_ESCAPES = re.compile(
    r"(?:\x1b[PX^_\]]|[\x90\x98\x9d-\x9f]).*?(?:\x1b\\|[\x07\x9c]|\Z)"
    r"|(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]"
    r"|\x1b[ -/]*[0-~]", re.DOTALL)


def safe_text(value: str, *, single_line: bool = False) -> str:
    if value.isprintable():
        return value
    value = _ESCAPES.sub("", value)
    cleaned = "".join(
        (" " if single_line else "\n") if c in "\n\u2028\u2029" else
        " " if c == "\t" else c
        for c in value if c in "\n\t" or unicodedata.category(c) not in {"Cc", "Cf", "Cs"})
    return cleaned


def display(value, *, single_line: bool = False):
    if isinstance(value, str):
        return safe_text(value, single_line=single_line)
    if isinstance(value, dict):
        return {safe_text(k) if isinstance(k, str) else k: display(v, single_line=single_line)
                for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [display(v, single_line=single_line) for v in value]
    return value
