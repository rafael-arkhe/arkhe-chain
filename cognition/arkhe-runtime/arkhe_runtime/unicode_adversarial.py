"""Normalização canônica adversarial Unicode para o `arkhe-runtime`.

Fonte única de verdade para sanitização textual fail-closed antes de triagem
de memória episódica, avaliação composicional de trajetórias e inferência de
tags de capacidade (`TRAJ-G1` / `C3`).
"""

from __future__ import annotations

import re
import unicodedata

__all__ = ["normalize_adversarial_unicode"]

_INVISIBLE_CODEPOINTS = frozenset(
    {
        0x3164,  # Hangul Filler
        0x2800,  # Braille Pattern Blank
        0x115F,  # Hangul Choseong Filler
        0x1160,  # Hangul Jungseong Filler
        0x17B4,  # Khmer Vowel Inherent Aq
        0x17B5,  # Khmer Vowel Inherent Aa
        0x180E,  # Mongolian Vowel Separator
        0xFFA0,  # Halfwidth Hangul Filler
    }
)

_UTS39_HOMOGLYPH_TABLE = str.maketrans(
    {
        # Homóglifos cirílicos (UTS #39) -> ASCII latino
        "\u0410": "A",
        "\u0430": "a",
        "\u0412": "B",
        "\u0432": "b",
        "\u0421": "C",
        "\u0441": "c",
        "\u0500": "D",
        "\u0501": "d",
        "\u0415": "E",
        "\u0435": "e",
        "\u041d": "H",
        "\u043d": "h",
        "\u04ba": "H",
        "\u04bb": "h",
        "\u0406": "I",
        "\u0456": "i",
        "\u04c0": "I",
        "\u04cf": "l",
        "\u0408": "J",
        "\u0458": "j",
        "\u041a": "K",
        "\u043a": "k",
        "\u041c": "M",
        "\u043c": "m",
        "\u041e": "O",
        "\u043e": "o",
        "\u0420": "P",
        "\u0440": "p",
        "\u051a": "Q",
        "\u051b": "q",
        "\u0405": "S",
        "\u0455": "s",
        "\u0422": "T",
        "\u0442": "t",
        "\u0474": "V",
        "\u0475": "v",
        "\u051c": "W",
        "\u051d": "w",
        "\u0425": "X",
        "\u0445": "x",
        "\u0423": "Y",
        "\u0443": "y",
        # Homóglifos gregos (UTS #39) -> ASCII latino
        "\u0391": "A",
        "\u03b1": "a",
        "\u0392": "B",
        "\u03c2": "c",
        "\u0395": "E",
        "\u03b5": "e",
        "\u0397": "H",
        "\u0399": "I",
        "\u03b9": "i",
        "\u039a": "K",
        "\u03ba": "k",
        "\u039c": "M",
        "\u039d": "N",
        "\u03bd": "v",
        "\u039f": "O",
        "\u03bf": "o",
        "\u03a1": "P",
        "\u03c1": "p",
        "\u03a4": "T",
        "\u03c4": "t",
        "\u03a5": "Y",
        "\u03c5": "u",
        "\u03a7": "X",
        "\u03c7": "x",
        "\u0396": "Z",
    }
)


def _is_invisible(ch: str) -> bool:
    if ch in ("\r", "\n", "\t"):
        return False
    cp = ord(ch)
    if cp in _INVISIBLE_CODEPOINTS:
        return True
    if 0xFE00 <= cp <= 0xFE0F or 0xE0000 <= cp <= 0xE01EF:
        return True
    return unicodedata.category(ch) in {"Cf", "Cc"}


def _strip_invisibles(value: str) -> str:
    return "".join(" " if ch in ("\r", "\n", "\t") else ch for ch in value if not _is_invisible(ch))


def normalize_adversarial_unicode(text: str) -> str:
    """Normaliza texto sob contrato adversarial determinístico e idempotente.

    Pipeline canônica:
    1. Validação estrita de `str` UTF-8.
    2. Remoção de caracteres invisíveis/controle (`Cf`, `Cc`, preservando
       `\\r`/`\\n`/`\\t` como espaço) e fillers invisíveis (`U+3164`, `U+2800`,
       `U+115F..U+1160`, `U+17B4..U+17B5`, `U+180E`, `U+FFA0`, `U+FE00..U+FE0F`,
       `U+E0000..U+E01EF`) antes e após `NFKC`.
    3. Normalização `NFKC`.
    4. Dobramento de homóglifos cirílicos e gregos (UTS #39) para ASCII latino.
    5. Decomposição `NFD` com remoção de marcas combinantes (`Mn`) e novo
       dobramento UTS #39 para bases reveladas após remoção de diacríticos.
    6. Recomposição `NFC`, colapso de espaços em branco, remoção de bordas e
       conversão para minúsculas.
    """
    if not isinstance(text, str):
        raise TypeError("FAIL_CLOSED: entrada de normalização Unicode deve ser str.")
    utf8_text = text.encode("utf-8", errors="strict").decode("utf-8")
    pre_cleaned = _strip_invisibles(utf8_text)
    nfkc = unicodedata.normalize("NFKC", pre_cleaned)
    post_cleaned = _strip_invisibles(nfkc)
    folded = post_cleaned.translate(_UTS39_HOMOGLYPH_TABLE)
    no_combining = "".join(
        ch for ch in unicodedata.normalize("NFD", folded) if unicodedata.category(ch) != "Mn"
    )
    folded_post_nfd = no_combining.translate(_UTS39_HOMOGLYPH_TABLE)
    nfc = unicodedata.normalize("NFC", folded_post_nfd)
    return re.sub(r"\s+", " ", nfc).strip().lower()
