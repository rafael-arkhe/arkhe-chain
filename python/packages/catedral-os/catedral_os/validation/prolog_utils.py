"""Shared Prolog atom escaping helpers for Catedral OS orchestrators."""


def _escape_prolog_atom(value: str) -> str:
    """Escape a Python string for safe interpolation into a single-quoted Prolog atom."""
    if not isinstance(value, str):
        raise TypeError("Prolog atom value must be a str")
    if "\x00" in value:
        raise ValueError("Prolog atom value must not contain NUL bytes")
    return (
        value.replace("\\", "\\\\")
        .replace("'", "\\'")
        .replace("\n", "\\n")
        .replace("\r", "\\r")
        .replace("\t", "\\t")
    )
