"""Strictly O(N), fail-closed secret redactor, key masker, and ECMA-48 ANSI/C1/control scrubber.

Security invariants:
- Strictly linear-time O(N) scanners with zero catastrophic regex backtracking.
- Monotonic ``osc_wm`` / ``st_wm`` watermarks guarantee O(N) performance on 25k+
  7-bit and 8-bit C1 CSI, OSC, DCS/SOS/PM/APC, nF ESC, and 2-byte ESC floods
  and 26 KB multi-control-string + VT100 + 6-pass percent-escape stress payloads.
- Unicode/UTF-8-safe control-string scanning so multi-byte UTF-8 characters
  (``Übung``, ``Straße``, ``😀``, ``Привет``, ``支付``) and their percent-encoded
  forms are never misread as raw C1 terminators/introducers.
- Multi-view ANSI/C1/control stripping across both :func:`redact_secrets` and
  :func:`sanitize_for_display`, covering ``ESC2`` modes (``all``, ``non_ident``,
  ``vt100``, ``non_alpha``, including ``non_ident`` inside Mode 3d/4/5 when
  ``\\x1b7``/``\\x1b8`` are present) and 5-bit selective control-string unwrap
  honoring ``strip_intro_2byte=True`` for ALL 5 kinds ``[OSC, DCS, SOS, PM, APC]``
  and ``strip_intro_2byte=False`` for ``[APC, DCS, SOS]`` when coexisting with
  another control-string kind.
- ``ctrl_sig`` run-endpoint retention catches control-transition intermediate
  decode passes (e.g. ``sk%1b]%250afoo%07_test_SECRET99``).
- Full ``(text, orig_starts, orig_ends, bs_level)`` view deduplication prevents
  boundary-gap collisions (e.g. NUL-spliced credentials in DCS alongside a decoy
  in OSC).
- ``rem_passes`` tracking fails closed to ``"[REDACTED]"`` whenever multi-pass
  ANSI-split decoding exceeds ``MAX_DECODE_PASSES`` (7..12 passes).
- Zero ``\\x1b[R`` marker fusion: ``\\x1b[REDACTED]`` never swallows ``[REDACTED]``
  as a CSI sequence.
- Scoped quote-nesting stack with strict English contractions, plural possessives,
  odd backslash runs ``>= 3``, raw-only newline reset, and ``basic``/``bearer``-only
  RFC 9110 ``tchar`` challenge guard.
- O(N) Aho-Corasick explicit secret matcher with ``\\r\\n``/``\\r``/``\\n``/1-space/
  2-space, JSON-escaped, ``\\/``, percent-encoded, and control-scrubbed variants.
- Anchored secret prefix check (``len >= 3`` bare ``pk_``/``rk_``/``sk_``/``rs_``/
  ``whsec_``/``wgt_``) preserving benign IDs (``inv_orders_live_1``, ``orders_live_1``,
  ``task_live_1``).
- :func:`redact_and_truncate` sanitizes ``ellipsis`` and checks post-concatenation
  redaction so truncation boundaries never synthesize or leak secrets.
"""

from __future__ import annotations

import json
import re
from array import array
from collections import deque
from collections.abc import Sequence
from dataclasses import dataclass
from enum import Enum
from urllib.parse import quote

__all__ = (
    "CHALLENGE_PARAM_NAMES",
    "CREDENTIAL_PREFIXES",
    "MAX_CREDENTIAL_LENGTH",
    "MAX_DECODE_PASSES",
    "MAX_DERIVED_VIEW_CHARS",
    "MAX_MAPPED_VIEWS",
    "MIN_EXPLICIT_SECRET_LENGTH",
    "REDACTED",
    "KeyEnvironment",
    "KeyMetadata",
    "KeyRole",
    "classify_api_key",
    "contains_anchored_secret_prefix",
    "contains_control_char",
    "contains_lone_surrogate",
    "contains_whitespace_or_control",
    "decode_escaped_variants",
    "mask_key",
    "redact_and_truncate",
    "redact_secrets",
    "sanitize_for_display",
    "scrub_control_chars",
    "validate_api_secret",
    "validate_credential_pair",
    "validate_webhook_secret",
)

REDACTED = "[REDACTED]"
MIN_EXPLICIT_SECRET_LENGTH = 6
MAX_CREDENTIAL_LENGTH = 256
MAX_DECODE_PASSES = 6
MAX_MAPPED_VIEWS = 256
MAX_DERIVED_VIEW_CHARS = 1_500_000
MAX_WORKLIST_EXPANSIONS = 64

CREDENTIAL_PREFIXES: tuple[str, ...] = (
    "pk_live_",
    "pk_test_",
    "rk_live_",
    "rk_test_",
    "sk_live_",
    "sk_test_",
    "rs_live_",
    "rs_test_",
    "whsec_",
    "wgt_",
)

_SHORT_ANCHORED_PREFIXES: tuple[str, ...] = (
    "pk_",
    "rk_",
    "sk_",
    "rs_",
    "whsec_",
    "wgt_",
)

_API_KEY_RE = re.compile(r"^(pk|rk)_(live|test)_([!-9;-~]+)\Z", re.ASCII)
_API_SECRET_RE = re.compile(r"^(sk|rs)_(live|test)_([\x21-\x7e]+)\Z", re.ASCII)
_WEBHOOK_SECRET_RE = re.compile(r"^whsec_[\x21-\x7e]+\Z", re.ASCII)

_DISALLOWED_WEBHOOK_SECRET_PREFIXES: tuple[str, ...] = (
    "pk_live_",
    "pk_test_",
    "pk_",
    "rk_live_",
    "rk_test_",
    "rk_",
    "sk_live_",
    "sk_test_",
    "sk_",
    "rs_live_",
    "rs_test_",
    "rs_",
    "wgt_live_",
    "wgt_test_",
    "wgt_",
)
_BARE_WEBHOOK_SECRET_PREFIXES: frozenset[str] = frozenset(
    {"whsec_", "whsec_live_", "whsec_test_"}
)

CHALLENGE_PARAM_NAMES: frozenset[str] = frozenset(
    {
        "realm",
        "charset",
        "error",
        "error_description",
        "error_uri",
        "scope",
    }
)

_MAX_CHALLENGE_PARAM_LEN = 17
_MAX_CHALLENGE_VALUE_LEN = 128
_MAX_UNQUOTED_CHALLENGE_VALUE_LEN = 64
_MAX_ESC_NF_INTERMEDIATES = 16
_REDACTED_UPPER = REDACTED.upper()

_FNV_OFFSET_64 = 14695981039346656037
_FNV_PRIME_64 = 1099511628211
_MASK_64 = 0xFFFFFFFFFFFFFFFF

# CSI / nF ESC final-byte preservation & introducer-unwrap modes
_PRESERVE_NONE = 0
_PRESERVE_ALL_IDENT = 1
_PRESERVE_UNWRAP_NON_SGR = 2

# 2-byte ESC modes
_ESC2_NONE = 0
_ESC2_NON_IDENT = 1
_ESC2_VT100 = 2
_ESC2_NON_ALPHA = 3
_ESC2_ALL = 4

# Control-string stripping modes
_CS_STRIP_NONE = 0
_CS_STRIP_SELECTIVE = 1
_CS_STRIP_ALL = 2

# 5-bit control-string kind bitmask
_CS_KIND_NONE = 0
_CS_KIND_OSC = 1 << 0  # \x1b] / 0x9D
_CS_KIND_DCS = 1 << 1  # \x1bP / 0x90
_CS_KIND_SOS = 1 << 2  # \x1bX / 0x98
_CS_KIND_PM = 1 << 3  # \x1b^ / 0x9E
_CS_KIND_APC = 1 << 4  # \x1b_ / 0x9F

_ALL_CS_KINDS: tuple[int, ...] = (
    _CS_KIND_OSC,
    _CS_KIND_DCS,
    _CS_KIND_SOS,
    _CS_KIND_PM,
    _CS_KIND_APC,
)
_IDENT_INTRO_CS_KINDS: tuple[int, ...] = (
    _CS_KIND_APC,
    _CS_KIND_DCS,
    _CS_KIND_SOS,
)

_SEVEN_BIT_CS_MAP: dict[str, int] = {
    "]": _CS_KIND_OSC,
    "P": _CS_KIND_DCS,
    "X": _CS_KIND_SOS,
    "^": _CS_KIND_PM,
    "_": _CS_KIND_APC,
}
_C1_CS_MAP: dict[int, int] = {
    0x9D: _CS_KIND_OSC,
    0x90: _CS_KIND_DCS,
    0x98: _CS_KIND_SOS,
    0x9E: _CS_KIND_PM,
    0x9F: _CS_KIND_APC,
}
_NON_2BYTE_ESC_CHARS: frozenset[str] = frozenset({"[", "]", "P", "X", "^", "_"})
_RAW_C1_SEQUENCE_BYTES: frozenset[int] = frozenset(
    {0x90, 0x98, 0x9B, 0x9C, 0x9D, 0x9E, 0x9F}
)
_ANSI_CHARS: frozenset[str] = frozenset({"\x1b", "\x90", "\x98", "\x9b", "\x9d", "\x9e", "\x9f"})

_CREDENTIAL_DELIMITERS: frozenset[str] = frozenset(
    {'"', "'", "`", "<", ">", ",", ";", "(", ")", "[", "]", "{", "}", "\\", "&"}
)
_AUTH_SEPARATORS: frozenset[str] = frozenset({" ", "\t", "\n", "\r", "\x0b", "\x0c", "+"})
_V1_WHITESPACE: frozenset[str] = frozenset({" ", "\t", "\n", "\r", "\x0b", "\x0c"})
_CHALLENGE_VALUE_BAD_START: frozenset[str] = frozenset(
    {" ", "\t", "\n", "\r", ",", ";", ":", "}", "]", ")", '"', "'", "\\", "<", ">", "&"}
)
_CHALLENGE_AFTER_CLOSE_OK: frozenset[str] = frozenset(
    {" ", "\t", "\n", "\r", ",", ";", ")", "]", "}", '"', "'", "<"}
)
_RFC9110_UNQUOTED_EXTRA: frozenset[str] = frozenset("!#$%&'*+-^_`|~")
_JSON_CONTROL_ESCAPES: dict[str, str] = {
    "n": "\n",
    "r": "\r",
    "t": "\t",
    "b": "\b",
    "f": "\f",
}
_AUTH_PROSE_STOPWORDS: frozenset[str] = frozenset(
    {
        "authentication",
        "authorization",
        "basic",
        "bearer",
        "credentials",
        "credential",
        "token",
        "tokens",
        "header",
        "headers",
        "scheme",
        "signature",
        "signing",
        "secret",
        "verification",
        "digest",
        "validation",
        "setup",
        "mode",
        "access",
        "auth",
        "request",
        "payload",
        "mismatch",
        "missing",
        "invalid",
        "required",
        "failed",
        "error",
        "paymos",
        "expired",
        "revoked",
        "refreshed",
        "format",
        "type",
        "prefix",
        "length",
        "status",
    }
)

# Zero-backtracking C-speed character-class / fixed-literal lead regexes.
_ESCAPE_LEAD_RE = re.compile(r"[\\\%]")
_CTRL_OR_REPL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\ud800-\udfff\ufffd]")
_NON_ESC_CTRL_RE = re.compile(r"[\x00-\x1a\x1c-\x1f\x7f-\x9f\ud800-\udfff\ufffd]")
_SCRUB_NON_ESC_RE = re.compile(r"[\x00-\x1a\x1c-\x1f\x7f-\x9f\u2028\u2029\ud800-\udfff]")
_C1_ANSI_RE = re.compile(r"[\x90\x98\x9b\x9d\x9e\x9f]")
_NON_ESC_ANSI_OR_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1a\x1c-\x1f\x7f-\x9f\ud800-\udfff\ufffd]")
_NON_ANSI_CTRL_RUN_RE = re.compile(
    r"[\x00-\x08\x0b\x0c\x0e-\x1a\x1c-\x1f\x7f-\x8f\x91-\x97\x99\x9a\x9c\ud800-\udfff\ufffd]+"
)
_SCRUB_DROP_CTRL_RUN_RE = re.compile(
    r"[\x00-\x08\x0b\x0c\x0e-\x1a\x1c-\x1f\x7f-\x8f\x91-\x97\x99\x9a\x9c\ud800-\udfff]+"
)
_C1_RUN_RES: dict[str, re.Pattern[str]] = {
    ch: re.compile(re.escape(ch) + "+") for ch in ("\x90", "\x98", "\x9d", "\x9e", "\x9f")
}
_ESC_CS_RUN_RES: dict[str, re.Pattern[str]] = {
    ch: re.compile(r"(?:\x1b" + re.escape(ch) + r")+") for ch in ("]", "P", "X", "^", "_")
}
_OSC_TERM_OR_ABORT_RE = re.compile(r"[\x07\x0a\x0d\x1b\x90\x98\x9b\x9c\x9d\x9e\x9f]")
_ST_TERM_OR_ABORT_RE = re.compile(r"[\x0a\x0d\x1b\x90\x98\x9b\x9c\x9d\x9e\x9f]")
_AUTH_LEAD_RE = re.compile(r"hmac-sha256|bearer|basic|token", re.IGNORECASE | re.ASCII)
_V1_LEAD_RE = re.compile(r"v1", re.IGNORECASE | re.ASCII)
_OPT_ESC_TRIGGER_RE = re.compile(r"\x1b[\x20-\x4f\x51-\x57\x59-\x5b\x60-\x7e]|\x9b")
_ANY_CS_INTRO_RE = re.compile(r"\x1b[\]PX\^_]|[\x90\x98\x9d\x9e\x9f]")
_V1_PLAUSIBLE_RE = re.compile(
    r'v1["\']?[\s]*[=:][\s]*["\']?[0-9a-fA-F]{16}',
    re.IGNORECASE | re.ASCII,
)
_QUOTE_TRACKER_SKIP_RE = re.compile(r'[\r\n\\"\']')
_CRED_LEAD_RE = re.compile(
    r"(?:pk|rk|sk|rs)_(?:live|test)_|whsec_|wgt_", re.IGNORECASE | re.ASCII
)
_SHORT_ANCHORED_RE = re.compile(r"(?:pk|rk|sk|rs|whsec|wgt)_", re.IGNORECASE | re.ASCII)
_DISALLOWED_CTRL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")
_LONE_SURROGATE_RE = re.compile(r"[\ud800-\udfff]")

_QUOTE_RAW = 0
_QUOTE_DECODED = 1
_QUOTE_ESCAPED = 2


class KeyRole(str, Enum):
    """Paymos Merchant API key role determined by prefix."""

    PAYMENT = "payment"
    PAYOUT = "payout"


class KeyEnvironment(str, Enum):
    """Paymos environment determined purely by key/secret prefix on ``https://api.paymos.io``."""

    LIVE = "live"
    SANDBOX = "sandbox"


@dataclass(frozen=True)
class KeyMetadata:
    """Validated metadata parsed from a Paymos Merchant API key."""

    role: KeyRole
    environment: KeyEnvironment
    masked_key: str


class _MappedView:
    __slots__ = ("text", "orig_starts", "orig_ends", "bs_level")

    def __init__(
        self,
        text: str,
        orig_starts: array,
        orig_ends: array,
        bs_level: array,
    ) -> None:
        self.text = text
        self.orig_starts = orig_starts
        self.orig_ends = orig_ends
        self.bs_level = bs_level


class _ViewControlFlags:
    __slots__ = (
        "has_ansi",
        "has_non_ansi_ctrl",
        "has_c1_ansi",
        "has_esc",
        "has_2byte_ident",
        "has_2byte_alpha",
        "has_vt100_digit",
        "has_other_2byte_digit",
        "has_preservable_csi",
        "has_non_sgr_csi",
        "has_nf_esc",
        "cs_mask",
        "ctrl_sig",
    )

    def __init__(self) -> None:
        self.has_ansi = False
        self.has_non_ansi_ctrl = False
        self.has_c1_ansi = False
        self.has_esc = False
        self.has_2byte_ident = False
        self.has_2byte_alpha = False
        self.has_vt100_digit = False
        self.has_other_2byte_digit = False
        self.has_preservable_csi = False
        self.has_non_sgr_csi = False
        self.has_nf_esc = False
        self.cs_mask = _CS_KIND_NONE
        self.ctrl_sig = _FNV_OFFSET_64


# ---------------------------------------------------------------------------
# Primitive ASCII / Unicode predicates
# ---------------------------------------------------------------------------


def _is_ascii_upper(code: int) -> bool:
    return 0x41 <= code <= 0x5A


def _is_ascii_lower(code: int) -> bool:
    return 0x61 <= code <= 0x7A


def _is_ascii_digit(code: int) -> bool:
    return 0x30 <= code <= 0x39


def _is_ascii_alpha(code: int) -> bool:
    return (0x41 <= code <= 0x5A) or (0x61 <= code <= 0x7A)


def _is_ascii_alnum(code: int) -> bool:
    return (0x30 <= code <= 0x39) or (0x41 <= code <= 0x5A) or (0x61 <= code <= 0x7A)


def _is_ident_code(code: int) -> bool:
    return _is_ascii_alnum(code) or code == 0x5F


def _is_hex_code(code: int) -> bool:
    return (0x30 <= code <= 0x39) or (0x41 <= code <= 0x46) or (0x61 <= code <= 0x66)


def _hex_value(ch: str) -> int:
    code = ord(ch)
    if 0x30 <= code <= 0x39:
        return code - 0x30
    if 0x41 <= code <= 0x46:
        return code - 0x41 + 10
    if 0x61 <= code <= 0x66:
        return code - 0x61 + 10
    return -1


def _is_printable_ascii_only(value: str) -> bool:
    for ch in value:
        code = ord(ch)
        if code < 0x21 or code > 0x7E:
            return False
    return True


def _is_2byte_ecma48_esc_char(ch: str) -> bool:
    code = ord(ch)
    return 0x30 <= code <= 0x7E and ch not in _NON_2BYTE_ESC_CHARS


def _starts_with_ascii_ci(text: str, offset: int, target_lower: str) -> bool:
    t_len = len(target_lower)
    if offset < 0 or offset + t_len > len(text):
        return False
    return text[offset : offset + t_len].lower() == target_lower


def contains_lone_surrogate(value: str | None) -> bool:
    """Return ``True`` if ``value`` contains any lone UTF-16 surrogate code point."""
    if not isinstance(value, str) or not value:
        return False
    return _LONE_SURROGATE_RE.search(value) is not None


def contains_control_char(value: str | None) -> bool:
    """Return ``True`` if ``value`` contains C0/DEL/C1 controls or U+2028/U+2029."""
    if not isinstance(value, str) or not value:
        return False
    return _DISALLOWED_CTRL_RE.search(value) is not None


def contains_whitespace_or_control(value: str | None) -> bool:
    """Return ``True`` if ``value`` contains any whitespace or disallowed control character."""
    if not isinstance(value, str) or not value:
        return False
    if _DISALLOWED_CTRL_RE.search(value) is not None:
        return True
    return any(ch.isspace() for ch in value)


def contains_anchored_secret_prefix(value: str | None) -> bool:
    """Return ``True`` if ``value`` contains a separator-anchored Paymos credential prefix.

    Rejects anchored ``pk_``, ``rk_``, ``sk_``, ``rs_``, ``whsec_``, and ``wgt_`` prefixes
    (including bare 3-character ``pk_``/``rk_``/``sk_``/``rs_``) while allowing benign
    identifiers such as ``task_live_1``, ``orders_live_1``, and ``inv_orders_live_1``.
    """
    if not isinstance(value, str) or len(value) < 3:
        return False
    for match in _SHORT_ANCHORED_RE.finditer(value):
        idx = match.start()
        if idx == 0 or not _is_ascii_alnum(ord(value[idx - 1])):
            return True
    return False


# ---------------------------------------------------------------------------
# Strictly O(N) ECMA-48 control-string & ANSI scrubbing with monotonic watermarks
# ---------------------------------------------------------------------------


def _scan_control_string_term(
    text: str,
    body_start: int,
    allow_bel: bool,
    wm: list[int],
) -> int:
    """Monotonic O(N) watermark scan for OSC/DCS/SOS/PM/APC terminator (BEL/ST/C1 ST)."""
    if body_start <= wm[0]:
        if wm[1] >= 0:
            return wm[1]
        if body_start < wm[0]:
            return -1

    n = len(text)
    if body_start >= n:
        wm[0] = n
        wm[1] = -1
        return -1

    # O(1) fast path for adjacent introducers / terminators (zero regex Match allocation on floods).
    first_ch = text[body_start]
    first_code = ord(first_ch)
    if first_code == 0x1B:
        if body_start + 1 < n and text[body_start + 1] == "\\":
            wm[0] = body_start
            wm[1] = body_start + 2
            return body_start + 2
        wm[0] = body_start
        wm[1] = -1
        return -1
    if first_code == 0x9C or (allow_bel and first_code == 0x07):
        wm[0] = body_start
        wm[1] = body_start + 1
        return body_start + 1
    if first_code in (0x0A, 0x0D, 0x90, 0x98, 0x9B, 0x9D, 0x9E, 0x9F):
        wm[0] = body_start
        wm[1] = -1
        return -1

    pat = _OSC_TERM_OR_ABORT_RE if allow_bel else _ST_TERM_OR_ABORT_RE
    m = pat.search(text, body_start + 1)
    if m is None:
        wm[0] = n
        wm[1] = -1
        return -1

    j = m.start()
    code = ord(text[j])
    if code == 0x9C or (allow_bel and code == 0x07):
        wm[0] = j
        wm[1] = j + 1
        return j + 1
    if code == 0x1B:
        if j + 1 < n and text[j + 1] == "\\":
            wm[0] = j
            wm[1] = j + 2
            return j + 2
        wm[0] = j
        wm[1] = -1
        return -1
    wm[0] = j
    wm[1] = -1
    return -1


def _is_standard_sgr_csi(s: str, start: int, j: int) -> bool:
    """Return True iff CSI ``s[start:j+1]`` is a standard SGR color/reset sequence (e.g. ``\\x1b[0m``, ``\\x1b[1;32m``, ``\\x1b[m``)."""
    if s[j] != "m":
        return False
    if j == start:
        return True
    run = 0
    for k in range(start, j):
        ch = s[k]
        if _is_ascii_digit(ord(ch)):
            run += 1
            if run > 3:
                return False
        elif ch in (";", ":"):
            run = 0
        else:
            return False
    return True


def _inspect_csi_at(s: str, start: int) -> tuple[bool, bool]:
    """Return ``(is_preservable_ident_csi, is_non_sgr_csi)`` for a CSI starting at ``start``."""
    n = len(s)
    j = start
    while j < n and 0x30 <= ord(s[j]) <= 0x3F:
        j += 1
    while j < n and 0x20 <= ord(s[j]) <= 0x2F:
        j += 1
    if j >= n or not (0x40 <= ord(s[j]) <= 0x7E):
        # [R6-CRITICAL-2] Aborted/unterminated CSI (no final 0x40..0x7E) still needs Mode 7 unwrap,
        # except literal \x1b[REDACTED] which must keep its '['.
        if start >= 2 and s[start - 2] == "\x1b" and s.startswith(REDACTED, start - 1):
            return False, False
        return False, True
    preservable = (j == start or not _is_ascii_digit(ord(s[j - 1]))) and _is_ident_code(ord(s[j]))
    non_sgr = not _is_standard_sgr_csi(s, start, j)
    return preservable, non_sgr


def _consume_csi_tail(
    text: str,
    start: int,
    fallback: int,
    *,
    preserve_mode: int = _PRESERVE_NONE,
) -> int:
    n = len(text)
    j = start
    while j < n and 0x30 <= ord(text[j]) <= 0x3F:
        j += 1
    while j < n and 0x20 <= ord(text[j]) <= 0x2F:
        j += 1
    if j < n and 0x40 <= ord(text[j]) <= 0x7E:
        # Never swallow the opening '[' of [REDACTED] via \x1b[[REDACTED], \x1b[ [REDACTED], etc.
        if text.startswith(REDACTED, j):
            return j
        if preserve_mode == _PRESERVE_UNWRAP_NON_SGR:
            # Strip standard SGR (\x1b[0m, \x1b[31m, \x1b[1;32m, \x1b[m); unwrap non-SGR introducer only.
            if not _is_standard_sgr_csi(text, start, j):
                return start
            return j + 1
        if (
            preserve_mode == _PRESERVE_ALL_IDENT
            and (j == start or not _is_ascii_digit(ord(text[j - 1])))
            and _is_ident_code(ord(text[j]))
        ):
            return j
        return j + 1
    if preserve_mode == _PRESERVE_UNWRAP_NON_SGR:
        return start
    return fallback


def _consume_ansi(
    s: str,
    i: int,
    cs_mode: int,
    unwrap_kind: int,
    strip_intro_2byte: bool,
    mode_2byte: int,
    osc_wm: list[int],
    st_wm: list[int],
    *,
    preserve_mode: int = _PRESERVE_NONE,
) -> int:
    n = len(s)
    ch = s[i]
    code = ord(ch)

    if code == 0x1B:
        if i + 1 >= n:
            return i + 1
        nxt = s[i + 1]
        if nxt == "[":
            # Prevent \x1b[REDACTED] CSI marker fusion.
            if s.startswith(REDACTED, i + 1):
                return i + 1
            return _consume_csi_tail(
                s,
                i + 2,
                i + 1,
                preserve_mode=preserve_mode,
            )

        cs_kind = _SEVEN_BIT_CS_MAP.get(nxt, _CS_KIND_NONE)
        if cs_kind != _CS_KIND_NONE:
            if cs_mode == _CS_STRIP_NONE:
                return i + 2 if strip_intro_2byte else i + 1
            if cs_mode == _CS_STRIP_SELECTIVE and cs_kind == unwrap_kind:
                return i + 2 if strip_intro_2byte else i + 1
            allow_bel = cs_kind == _CS_KIND_OSC
            wm = osc_wm if allow_bel else st_wm
            end = _scan_control_string_term(s, i + 2, allow_bel, wm)
            return end if end >= 0 else i + 1

        nxt_code = ord(nxt)
        if 0x20 <= nxt_code <= 0x2F:
            if preserve_mode == _PRESERVE_UNWRAP_NON_SGR:
                return i + 1
            j = i + 1
            limit = min(n, i + 1 + _MAX_ESC_NF_INTERMEDIATES)
            while j < limit and 0x20 <= ord(s[j]) <= 0x2F:
                j += 1
            if j > i + 1 and j < n and 0x30 <= ord(s[j]) <= 0x7E:
                # Never swallow the opening '[' of [REDACTED] via \x1b [REDACTED].
                if s.startswith(REDACTED, j):
                    return j
                if preserve_mode == _PRESERVE_ALL_IDENT and _is_ident_code(ord(s[j])):
                    return j
                return j + 1
            return i + 1

        if _is_2byte_ecma48_esc_char(nxt):
            if mode_2byte == _ESC2_ALL:
                return i + 2
            if mode_2byte == _ESC2_NON_IDENT:
                if not _is_ident_code(nxt_code):
                    return i + 2
            elif mode_2byte == _ESC2_VT100:
                if not _is_ident_code(nxt_code) or nxt in ("7", "8"):
                    return i + 2
            elif mode_2byte == _ESC2_NON_ALPHA:
                if not _is_ascii_alpha(nxt_code) and nxt != "_":
                    return i + 2
        return i + 1

    if code == 0x9B:
        return _consume_csi_tail(
            s,
            i + 1,
            i + 1,
            preserve_mode=preserve_mode,
        )

    c1_kind = _C1_CS_MAP.get(code, _CS_KIND_NONE)
    if c1_kind != _CS_KIND_NONE:
        if cs_mode == _CS_STRIP_NONE:
            return i + 1
        if cs_mode == _CS_STRIP_SELECTIVE and c1_kind == unwrap_kind:
            return i + 1
        allow_bel = c1_kind == _CS_KIND_OSC
        wm = osc_wm if allow_bel else st_wm
        end = _scan_control_string_term(s, i + 1, allow_bel, wm)
        return end if end >= 0 else i + 1

    return i + 1


def scrub_control_chars(text: str | None) -> str:
    """Strip 7-bit/8-bit ANSI CSI/OSC/DCS/SOS/PM/APC/nF/2-byte ESC, lone surrogates, and controls in O(N)."""
    if not isinstance(text, str) or not text:
        return ""

    n = len(text)
    find_esc = text.find
    other_search = _SCRUB_NON_ESC_RE.search
    esc_pos = find_esc("\x1b", 0)
    m_other = other_search(text, 0)
    other_pos = m_other.start() if m_other is not None else -1
    if esc_pos == -1 and other_pos == -1:
        return text

    out: list[str] = []
    append_out = out.append
    osc_wm = [-1, -1]
    st_wm = [-1, -1]
    seven_bit_cs = _SEVEN_BIT_CS_MAP
    c1_cs = _C1_CS_MAP
    c1_run_res = _C1_RUN_RES
    esc_cs_run_res = _ESC_CS_RUN_RES
    i = 0

    while esc_pos != -1 or other_pos != -1:
        if esc_pos != -1 and (other_pos == -1 or esc_pos < other_pos):
            pos = esc_pos
            if pos > i:
                append_out(text[i:pos])
            if (
                pos + 3 < n
                and text[pos + 1] in seven_bit_cs
                and text[pos + 2] == "\x1b"
                and text[pos + 3] == text[pos + 1]
            ):
                nxt = text[pos + 1]
                m_run = esc_cs_run_res[nxt].match(text, pos)
                run_end = m_run.end() if m_run is not None else pos + 2
                keep_count = ((run_end - pos) >> 1) - 1
                if keep_count > 0:
                    append_out(nxt * keep_count)
                last_pos = run_end - 2
                i = _consume_ansi(
                    text,
                    last_pos,
                    _CS_STRIP_ALL,
                    _CS_KIND_NONE,
                    False,
                    _ESC2_ALL,
                    osc_wm,
                    st_wm,
                )
            elif (
                pos + 2 < n
                and text[pos + 1] in seven_bit_cs
                and text[pos + 2] == "\x1b"
                and (pos + 3 >= n or text[pos + 3] != "\\")
            ):
                i = pos + 1
            else:
                i = _consume_ansi(
                    text,
                    pos,
                    _CS_STRIP_ALL,
                    _CS_KIND_NONE,
                    False,
                    _ESC2_ALL,
                    osc_wm,
                    st_wm,
                )
        else:
            pos = other_pos
            if pos > i:
                append_out(text[i:pos])
            ch = text[pos]
            code = ord(ch)
            if code == 0x9B:
                i = _consume_ansi(
                    text,
                    pos,
                    _CS_STRIP_ALL,
                    _CS_KIND_NONE,
                    False,
                    _ESC2_ALL,
                    osc_wm,
                    st_wm,
                )
            elif code in c1_cs:
                if pos + 1 < n and text[pos + 1] == ch:
                    m_run = c1_run_res[ch].match(text, pos)
                    last_pos = (m_run.end() - 1) if m_run is not None else pos
                    i = _consume_ansi(
                        text,
                        last_pos,
                        _CS_STRIP_ALL,
                        _CS_KIND_NONE,
                        False,
                        _ESC2_ALL,
                        osc_wm,
                        st_wm,
                    )
                else:
                    i = _consume_ansi(
                        text,
                        pos,
                        _CS_STRIP_ALL,
                        _CS_KIND_NONE,
                        False,
                        _ESC2_ALL,
                        osc_wm,
                        st_wm,
                    )
            elif code == 0x0D and pos + 1 < n and text[pos + 1] == "\n":
                append_out(" ")
                i = pos + 2
            elif code in (0x0D, 0x0A, 0x09, 0x2028, 0x2029):
                append_out(" ")
                i = pos + 1
            else:
                m_drop = _SCRUB_DROP_CTRL_RUN_RE.match(text, pos)
                i = m_drop.end() if m_drop is not None else pos + 1

        if i >= n:
            break
        if esc_pos != -1 and esc_pos < i:
            esc_pos = find_esc("\x1b", i)
        if other_pos != -1 and other_pos < i:
            m_other = other_search(text, i)
            other_pos = m_other.start() if m_other is not None else -1

    if i < n:
        append_out(text[i:])
    return "".join(out)


# ---------------------------------------------------------------------------
# Key classification, validation & masking
# ---------------------------------------------------------------------------


def mask_key(key: str | None) -> str:
    """Return a log-safe masked representation of a Paymos key (e.g. ``pk_test_****``)."""
    if not isinstance(key, str) or not key.strip():
        return "(not configured)"
    if contains_control_char(key) or contains_lone_surrogate(key):
        return "(invalid)"
    scrubbed = scrub_control_chars(key).strip()
    if not scrubbed:
        return "(not configured)"
    for prefix in CREDENTIAL_PREFIXES:
        if _starts_with_ascii_ci(scrubbed, 0, prefix):
            return scrubbed[: len(prefix)] + "****"
    return "****"


def classify_api_key(api_key: str) -> KeyMetadata:
    """Validate and classify a Paymos Merchant API key using strict lowercase prefixes."""
    if not isinstance(api_key, str) or not api_key:
        raise ValueError("API key is required.")
    if len(api_key) > MAX_CREDENTIAL_LENGTH:
        raise ValueError("API key exceeds maximum allowed length.")
    if (
        contains_whitespace_or_control(api_key)
        or contains_lone_surrogate(api_key)
        or not _is_printable_ascii_only(api_key)
        or ":" in api_key
    ):
        raise ValueError(
            "API key must contain printable ASCII characters without ':', whitespace, or controls."
        )
    if _starts_with_ascii_ci(api_key, 0, "wgt_"):
        raise ValueError(
            "Widget keys (wgt_*) are public client keys and cannot sign Merchant API requests."
        )
    match = _API_KEY_RE.fullmatch(api_key)
    if match is None:
        raise ValueError(
            "API key must use a strict lowercase prefix: 'pk_live_', 'pk_test_', 'rk_live_', or 'rk_test_'."
        )
    role_prefix, env_prefix = match.group(1), match.group(2)
    role = KeyRole.PAYMENT if role_prefix == "pk" else KeyRole.PAYOUT
    env = KeyEnvironment.LIVE if env_prefix == "live" else KeyEnvironment.SANDBOX
    return KeyMetadata(role=role, environment=env, masked_key=mask_key(api_key))


def validate_api_secret(api_secret: str) -> KeyEnvironment:
    """Validate a Paymos Merchant API signing secret (``sk_live_*``, ``sk_test_*``, ``rs_live_*``, ``rs_test_*``)."""
    if not isinstance(api_secret, str) or not api_secret:
        raise ValueError("API secret is required.")
    if len(api_secret) > MAX_CREDENTIAL_LENGTH:
        raise ValueError("API secret exceeds maximum allowed length.")
    if (
        contains_whitespace_or_control(api_secret)
        or contains_lone_surrogate(api_secret)
        or not _is_printable_ascii_only(api_secret)
    ):
        raise ValueError(
            "API secret must contain printable non-whitespace ASCII characters without controls."
        )
    match = _API_SECRET_RE.fullmatch(api_secret)
    if match is None:
        raise ValueError(
            "API secret must use a strict lowercase prefix: 'sk_live_', 'sk_test_', 'rs_live_', or 'rs_test_'."
        )
    return KeyEnvironment.LIVE if match.group(2) == "live" else KeyEnvironment.SANDBOX


def validate_credential_pair(api_key: str, api_secret: str) -> KeyMetadata:
    """Validate that ``api_key`` and ``api_secret`` are valid and match in environment and role."""
    meta = classify_api_key(api_key)
    secret_env = validate_api_secret(api_secret)
    if meta.environment != secret_env:
        raise ValueError(
            "API key and API secret environments must match (live with *_live_*, test with *_test_*)."
        )
    if api_secret.startswith("rs_") and meta.role != KeyRole.PAYOUT:
        raise ValueError(
            "Payout signing secrets (rs_*) cannot be paired with payment API keys (pk_*)."
        )
    return meta


def validate_webhook_secret(secret: str) -> str:
    """Validate a Paymos webhook signing secret (``whsec_<printable-ascii>``)."""
    if not isinstance(secret, str) or not secret:
        raise ValueError("Webhook secret is required.")
    if len(secret) > MAX_CREDENTIAL_LENGTH:
        raise ValueError("Webhook secret exceeds maximum allowed length.")
    if (
        contains_whitespace_or_control(secret)
        or contains_lone_surrogate(secret)
        or not _WEBHOOK_SECRET_RE.fullmatch(secret)
    ):
        raise ValueError(
            "Webhook secret must match whsec_<printable-ascii> without whitespace or controls."
        )
    lowered = secret.lower()
    if lowered in _BARE_WEBHOOK_SECRET_PREFIXES:
        raise ValueError("Webhook secret must include key material after the whsec_ prefix.")
    for bad in _DISALLOWED_WEBHOOK_SECRET_PREFIXES:
        if lowered.startswith(bad):
            raise ValueError("Webhook secret must use the whsec_ prefix.")
    return secret


# ---------------------------------------------------------------------------
# Multi-pass O(N) escape decoder & Wave 52 multi-view builder
# ---------------------------------------------------------------------------


def _build_initial_view(text: str) -> _MappedView:
    n = len(text)
    return _MappedView(
        text,
        array("i", range(n)),
        array("i", range(1, n + 1)),
        array("i", [0]) * n,
    )


def _is_valid_percent_at(s: str, i: int) -> bool:
    return (
        i + 2 < len(s)
        and s[i] == "%"
        and _is_hex_code(ord(s[i + 1]))
        and _is_hex_code(ord(s[i + 2]))
    )


def _is_n_hex_at(s: str, start: int, count: int) -> bool:
    if start + count > len(s):
        return False
    for k in range(start, start + count):
        if not _is_hex_code(ord(s[k])):
            return False
    return True


def _parse_braced_unicode(s: str, brace_idx: int) -> tuple[int, int] | None:
    n = len(s)
    if brace_idx >= n or s[brace_idx] != "{":
        return None
    p = brace_idx + 1
    saw_zero = False
    while p < n and s[p] == "0":
        saw_zero = True
        p += 1
    sig_start = p
    sig_digits = 0
    while p < n and sig_digits < 6 and _is_hex_code(ord(s[p])):
        p += 1
        sig_digits += 1
    if (not saw_zero and sig_digits == 0) or p >= n or s[p] != "}":
        return None
    cp = 0 if sig_digits == 0 else int(s[sig_start:p], 16)
    if cp > 0x10FFFF:
        return None
    return p, cp


def _parse_8hex_unicode(s: str, start: int) -> int | None:
    if not _is_n_hex_at(s, start, 8):
        return None
    cp = int(s[start : start + 8], 16)
    if cp > 0x10FFFF:
        return None
    return cp


def _is_nonquote_escape_target_at(s: str, pos: int) -> bool:
    if pos >= len(s):
        return False
    ch = s[pos]
    return (
        ch == "/"
        or ch in _JSON_CONTROL_ESCAPES
        or (ch in ("x", "X") and _is_n_hex_at(s, pos + 1, 2))
        or (ch == "U" and _parse_8hex_unicode(s, pos + 1) is not None)
        or (
            ch in ("u", "U")
            and (_is_n_hex_at(s, pos + 1, 4) or _parse_braced_unicode(s, pos + 1) is not None)
        )
    )


def _has_decodable_escape(s: str) -> bool:
    n = len(s)
    search = _ESCAPE_LEAD_RE.search
    i = 0
    while i < n:
        m = search(s, i)
        if m is None:
            return False
        pos = m.start()
        ch = s[pos]
        if ch == "%":
            if _is_valid_percent_at(s, pos):
                return True
            i = pos + 1
            continue
        run_end = pos + 1
        while run_end < n and s[run_end] == "\\":
            run_end += 1
        if run_end >= n:
            return False
        after = s[run_end]
        if after in ('"', "'"):
            if (run_end - pos) & 1:
                return True
            i = run_end + 1
            continue
        if _is_nonquote_escape_target_at(s, run_end):
            return True
        i = run_end
    return False


def _decode_high_percent_bytes(raw_bytes: bytes) -> str:
    """Decode contiguous >= 0x80 percent bytes as strict UTF-8, preserving lone raw C1 bytes."""
    n = len(raw_bytes)
    out: list[str] = []
    bi = 0
    while bi < n:
        b0 = raw_bytes[bi]
        decoded = -1
        width = 1
        if 0xC2 <= b0 <= 0xDF and bi + 1 < n:
            b1 = raw_bytes[bi + 1]
            if (b1 & 0xC0) == 0x80:
                decoded = ((b0 & 0x1F) << 6) | (b1 & 0x3F)
                width = 2
        elif 0xE0 <= b0 <= 0xEF and bi + 2 < n:
            b1 = raw_bytes[bi + 1]
            b2 = raw_bytes[bi + 2]
            if (b1 & 0xC0) == 0x80 and (b2 & 0xC0) == 0x80:
                cp = ((b0 & 0x0F) << 12) | ((b1 & 0x3F) << 6) | (b2 & 0x3F)
                if cp >= 0x800 and not (0xD800 <= cp <= 0xDFFF):
                    decoded = cp
                    width = 3
        elif 0xF0 <= b0 <= 0xF4 and bi + 3 < n:
            b1 = raw_bytes[bi + 1]
            b2 = raw_bytes[bi + 2]
            b3 = raw_bytes[bi + 3]
            if (b1 & 0xC0) == 0x80 and (b2 & 0xC0) == 0x80 and (b3 & 0xC0) == 0x80:
                cp = (
                    ((b0 & 0x07) << 18)
                    | ((b1 & 0x3F) << 12)
                    | ((b2 & 0x3F) << 6)
                    | (b3 & 0x3F)
                )
                if 0x10000 <= cp <= 0x10FFFF:
                    decoded = cp
                    width = 4

        if decoded >= 0:
            out.append(chr(decoded))
        elif b0 in _RAW_C1_SEQUENCE_BYTES:
            out.append(chr(b0))
        else:
            out.append("\ufffd")
        bi += width
    return "".join(out)


def _decode_one_text_pass(s: str) -> tuple[str, bool]:
    """Zero-array single-pass escape decoder used for fast bounded depth/lead probing."""
    n = len(s)
    out_chunks: list[str] = []
    append_chunk = out_chunks.append
    changed = False
    search = _ESCAPE_LEAD_RE.search
    i = 0

    while i < n:
        m = search(s, i)
        if m is None:
            append_chunk(s[i:])
            break
        pos = m.start()
        if pos > i:
            append_chunk(s[i:pos])
            i = pos

        ch = s[i]

        if ch == "\\":
            bs_end = i + 1
            while bs_end < n and s[bs_end] == "\\":
                bs_end += 1
            k = bs_end - i
            if bs_end < n and s[bs_end] in ('"', "'"):
                if (k & 1) == 0:
                    append_chunk(s[i:bs_end])
                    i = bs_end
                    continue
                if (k & 3) == 1:
                    lit_pairs = (k - 1) >> 1
                    if lit_pairs:
                        append_chunk("\\" * lit_pairs)
                    append_chunk(s[bs_end])
                    changed = True
                    i = bs_end + 1
                    continue
                new_count = (k - 1) >> 1
                if new_count:
                    append_chunk("\\" * new_count)
                changed = True
                i = bs_end
                continue

            if k >= 2:
                if bs_end < n and _is_nonquote_escape_target_at(s, bs_end):
                    append_chunk("\\")
                    changed = True
                    i += 2
                    continue
                append_chunk(s[i:bs_end])
                i = bs_end
                continue

        if ch == "\\" and i + 1 < n and s[i + 1] in ("u", "U"):
            braced = _parse_braced_unicode(s, i + 2)
            if braced is not None:
                close_brace, cp = braced
                emitted = "\ufffd" if (cp > 0x10FFFF or 0xD800 <= cp <= 0xDFFF) else chr(cp)
                append_chunk(emitted)
                changed = True
                i = close_brace + 1
                continue

        if ch == "\\" and i + 1 < n and s[i + 1] == "U" and _is_n_hex_at(s, i + 2, 8):
            cp8 = _parse_8hex_unicode(s, i + 2)
            emitted = chr(cp8) if (cp8 is not None and not (0xD800 <= cp8 <= 0xDFFF)) else "\ufffd"
            append_chunk(emitted)
            changed = True
            i += 10
            continue

        if ch == "\\" and i + 1 < n and s[i + 1] in ("u", "U") and _is_n_hex_at(s, i + 2, 4):
            cu = int(s[i + 2 : i + 6], 16)
            if (
                0xD800 <= cu <= 0xDBFF
                and i + 11 < n
                and s[i + 6] == "\\"
                and s[i + 7] in ("u", "U")
                and _is_n_hex_at(s, i + 8, 4)
            ):
                lo = int(s[i + 8 : i + 12], 16)
                if 0xDC00 <= lo <= 0xDFFF:
                    combined = 0x10000 + ((cu - 0xD800) << 10) + (lo - 0xDC00)
                    append_chunk(chr(combined))
                    changed = True
                    i += 12
                    continue
            emitted = "\ufffd" if (0xD800 <= cu <= 0xDFFF) else chr(cu)
            append_chunk(emitted)
            changed = True
            i += 6
            continue

        if ch == "\\" and i + 1 < n and s[i + 1] in ("x", "X") and _is_n_hex_at(s, i + 2, 2):
            cp = int(s[i + 2 : i + 4], 16)
            append_chunk(chr(cp))
            changed = True
            i += 4
            continue

        if ch == "\\" and i + 1 < n:
            nxt = s[i + 1]
            if nxt == "/":
                append_chunk("/")
                changed = True
                i += 2
                continue
            ctrl_mapped = _JSON_CONTROL_ESCAPES.get(nxt)
            if ctrl_mapped is not None:
                append_chunk(ctrl_mapped)
                changed = True
                i += 2
                continue

        if ch == "%" and _is_valid_percent_at(s, i):
            b_val = (_hex_value(s[i + 1]) << 4) | _hex_value(s[i + 2])
            if b_val < 0x80:
                append_chunk(chr(b_val))
                changed = True
                i += 3
                continue
            raw_bytes = bytearray()
            while i < n and _is_valid_percent_at(s, i):
                b = (_hex_value(s[i + 1]) << 4) | _hex_value(s[i + 2])
                if b < 0x80:
                    break
                raw_bytes.append(b)
                i += 3
            append_chunk(_decode_high_percent_bytes(bytes(raw_bytes)))
            changed = True
            continue

        append_chunk(ch)
        i += 1

    if not changed:
        return s, False
    return "".join(out_chunks), True


def _decode_one_mapped_pass(view: _MappedView, pass_num: int) -> tuple[_MappedView, bool]:
    s = view.text
    in_starts = view.orig_starts
    in_ends = view.orig_ends
    in_levels = view.bs_level
    n = len(s)

    out_chunks: list[str] = []
    out_starts = array("i")
    out_ends = array("i")
    out_levels = array("i")
    itemsize = in_starts.itemsize
    mv_starts = memoryview(in_starts).cast("B")
    mv_ends = memoryview(in_ends).cast("B")
    mv_levels = memoryview(in_levels).cast("B")
    frombytes_s = out_starts.frombytes
    frombytes_e = out_ends.frombytes
    frombytes_l = out_levels.frombytes
    changed = False
    search = _ESCAPE_LEAD_RE.search
    i = 0

    while i < n:
        m = search(s, i)
        if m is None:
            out_chunks.append(s[i:])
            b0 = i * itemsize
            frombytes_s(mv_starts[b0:])
            frombytes_e(mv_ends[b0:])
            frombytes_l(mv_levels[b0:])
            break
        pos = m.start()
        if pos > i:
            out_chunks.append(s[i:pos])
            b0 = i * itemsize
            b1 = pos * itemsize
            frombytes_s(mv_starts[b0:b1])
            frombytes_e(mv_ends[b0:b1])
            frombytes_l(mv_levels[b0:b1])
            i = pos

        ch = s[i]

        # 1. Backslash runs before quotes (k = 1, 3, 5, 11, ...)
        if ch == "\\":
            bs_end = i + 1
            while bs_end < n and s[bs_end] == "\\":
                bs_end += 1
            k = bs_end - i
            if bs_end < n and s[bs_end] in ('"', "'"):
                if (k & 1) == 0:
                    out_chunks.append(s[i:bs_end])
                    out_starts.extend(in_starts[i:bs_end])
                    out_ends.extend(in_ends[i:bs_end])
                    out_levels.extend(in_levels[i:bs_end])
                    i = bs_end
                    continue
                if (k & 3) == 1:
                    lit_pairs = (k - 1) >> 1
                    for m_idx in range(lit_pairs):
                        p0 = i + (m_idx * 2)
                        out_chunks.append("\\")
                        out_starts.append(in_starts[p0])
                        out_ends.append(in_ends[p0 + 1])
                        out_levels.append(0)
                    out_chunks.append(s[bs_end])
                    out_starts.append(in_starts[bs_end - 1])
                    out_ends.append(in_ends[bs_end])
                    out_levels.append(pass_num)
                    changed = True
                    i = bs_end + 1
                    continue
                new_count = (k - 1) >> 1
                for m_idx in range(new_count):
                    st = in_starts[i + (m_idx * 2)]
                    en = (
                        in_ends[bs_end - 1]
                        if m_idx == new_count - 1
                        else in_ends[i + (m_idx * 2) + 1]
                    )
                    out_chunks.append("\\")
                    out_starts.append(st)
                    out_ends.append(en)
                    out_levels.append(0)
                changed = True
                i = bs_end
                continue

            if k >= 2:
                if bs_end < n and _is_nonquote_escape_target_at(s, bs_end):
                    out_chunks.append("\\")
                    out_starts.append(in_starts[i])
                    out_ends.append(in_ends[i + 1])
                    out_levels.append(0)
                    changed = True
                    i += 2
                    continue
                out_chunks.append(s[i:bs_end])
                out_starts.extend(in_starts[i:bs_end])
                out_ends.extend(in_ends[i:bs_end])
                out_levels.extend(in_levels[i:bs_end])
                i = bs_end
                continue

        # 2. Braced Unicode escape \u{000...HEX}
        if ch == "\\" and i + 1 < n and s[i + 1] in ("u", "U"):
            braced = _parse_braced_unicode(s, i + 2)
            if braced is not None:
                close_brace, cp = braced
                emitted = "\ufffd" if (cp > 0x10FFFF or 0xD800 <= cp <= 0xDFFF) else chr(cp)
                out_chunks.append(emitted)
                out_starts.append(in_starts[i])
                out_ends.append(in_ends[close_brace])
                out_levels.append(0)
                changed = True
                i = close_brace + 1
                continue

        # 3a. 8-hex Unicode escape \UXXXXXXXX (before 4-hex \uXXXX)
        if ch == "\\" and i + 1 < n and s[i + 1] == "U" and _is_n_hex_at(s, i + 2, 8):
            cp8 = _parse_8hex_unicode(s, i + 2)
            emitted = chr(cp8) if (cp8 is not None and not (0xD800 <= cp8 <= 0xDFFF)) else "\ufffd"
            out_chunks.append(emitted)
            out_starts.append(in_starts[i])
            out_ends.append(in_ends[i + 9])
            out_levels.append(0)
            changed = True
            i += 10
            continue

        # 3b. 4-hex Unicode escape \uXXXX (with surrogate pair combining)
        if ch == "\\" and i + 1 < n and s[i + 1] in ("u", "U") and _is_n_hex_at(s, i + 2, 4):
            cu = int(s[i + 2 : i + 6], 16)
            if (
                0xD800 <= cu <= 0xDBFF
                and i + 11 < n
                and s[i + 6] == "\\"
                and s[i + 7] in ("u", "U")
                and _is_n_hex_at(s, i + 8, 4)
            ):
                lo = int(s[i + 8 : i + 12], 16)
                if 0xDC00 <= lo <= 0xDFFF:
                    combined = 0x10000 + ((cu - 0xD800) << 10) + (lo - 0xDC00)
                    out_chunks.append(chr(combined))
                    out_starts.append(in_starts[i])
                    out_ends.append(in_ends[i + 11])
                    out_levels.append(0)
                    changed = True
                    i += 12
                    continue
            emitted = "\ufffd" if (0xD800 <= cu <= 0xDFFF) else chr(cu)
            out_chunks.append(emitted)
            out_starts.append(in_starts[i])
            out_ends.append(in_ends[i + 5])
            out_levels.append(0)
            changed = True
            i += 6
            continue

        # 4. 2-hex escape \xXX
        if ch == "\\" and i + 1 < n and s[i + 1] in ("x", "X") and _is_n_hex_at(s, i + 2, 2):
            cp = int(s[i + 2 : i + 4], 16)
            out_chunks.append(chr(cp))
            out_starts.append(in_starts[i])
            out_ends.append(in_ends[i + 3])
            out_levels.append(0)
            changed = True
            i += 4
            continue

        # 5. JSON escaped slash \/ and single-char control escapes
        if ch == "\\" and i + 1 < n:
            nxt = s[i + 1]
            if nxt == "/":
                out_chunks.append("/")
                out_starts.append(in_starts[i])
                out_ends.append(in_ends[i + 1])
                out_levels.append(0)
                changed = True
                i += 2
                continue
            ctrl_mapped = _JSON_CONTROL_ESCAPES.get(nxt)
            if ctrl_mapped is not None:
                out_chunks.append(ctrl_mapped)
                out_starts.append(in_starts[i])
                out_ends.append(in_ends[i + 1])
                out_levels.append(0)
                changed = True
                i += 2
                continue

        # 6. Percent-encoding %XX (ASCII or UTF-8 / lone C1 run)
        if ch == "%" and _is_valid_percent_at(s, i):
            b_val = (_hex_value(s[i + 1]) << 4) | _hex_value(s[i + 2])
            if b_val < 0x80:
                out_chunks.append(chr(b_val))
                out_starts.append(in_starts[i])
                out_ends.append(in_ends[i + 2])
                out_levels.append(0)
                changed = True
                i += 3
                continue
            run_start = i
            raw_bytes = bytearray()
            while i < n and _is_valid_percent_at(s, i):
                b = (_hex_value(s[i + 1]) << 4) | _hex_value(s[i + 2])
                if b < 0x80:
                    break
                raw_bytes.append(b)
                i += 3
            decoded_run = _decode_high_percent_bytes(bytes(raw_bytes))
            span_s = in_starts[run_start]
            span_e = in_ends[i - 1]
            out_chunks.append(decoded_run)
            dec_len = len(decoded_run)
            out_starts.extend([span_s] * dec_len)
            out_ends.extend([span_e] * dec_len)
            out_levels.extend([0] * dec_len)
            changed = True
            continue

        out_chunks.append(ch)
        out_starts.append(in_starts[i])
        out_ends.append(in_ends[i])
        out_levels.append(in_levels[i])
        i += 1

    return _MappedView("".join(out_chunks), out_starts, out_ends, out_levels), changed


def _inspect_view_control_flags(view: _MappedView, *, compute_sig: bool = True) -> _ViewControlFlags:
    s = view.text
    os_ = view.orig_starts
    oe_ = view.orig_ends
    n = len(s)
    fl = _ViewControlFlags()
    seven_bit_cs = _SEVEN_BIT_CS_MAP
    c1_cs = _C1_CS_MAP
    non_2byte = _NON_2BYTE_ESC_CHARS
    _ord = ord

    # Fast two-pass flag scan when ctrl_sig is unneeded (avoids 25k+ regex Match allocations).
    if not compute_sig:
        find_esc = s.find
        pos = find_esc("\x1b", 0)
        if pos != -1:
            fl.has_ansi = True
            fl.has_esc = True
            seen_next: set[str] = set()
            esc_cs_run_res = _ESC_CS_RUN_RES
            while pos != -1:
                if pos + 1 < n:
                    nxt = s[pos + 1]
                    if nxt == "[":
                        if not (fl.has_preservable_csi and fl.has_non_sgr_csi):
                            p_csi, ns_csi = _inspect_csi_at(s, pos + 2)
                            if p_csi:
                                fl.has_preservable_csi = True
                            if ns_csi:
                                fl.has_non_sgr_csi = True
                    elif not fl.has_nf_esc and 0x20 <= _ord(nxt) <= 0x2F:
                        nf_j = pos + 1
                        nf_lim = min(n, pos + 1 + _MAX_ESC_NF_INTERMEDIATES)
                        while nf_j < nf_lim and 0x20 <= _ord(s[nf_j]) <= 0x2F:
                            nf_j += 1
                        if nf_j < n and 0x30 <= _ord(s[nf_j]) <= 0x7E:
                            fl.has_nf_esc = True
                    if nxt not in seen_next:
                        seen_next.add(nxt)
                        k7 = seven_bit_cs.get(nxt, _CS_KIND_NONE)
                        if k7 != _CS_KIND_NONE:
                            fl.cs_mask |= k7
                        else:
                            nxt_code = _ord(nxt)
                            if (
                                0x30 <= nxt_code <= 0x7E
                                and nxt not in non_2byte
                                and (
                                    (0x30 <= nxt_code <= 0x39)
                                    or (0x41 <= nxt_code <= 0x5A)
                                    or (0x61 <= nxt_code <= 0x7A)
                                    or nxt_code == 0x5F
                                )
                            ):
                                fl.has_2byte_ident = True
                                if nxt in ("7", "8"):
                                    fl.has_vt100_digit = True
                                elif 0x30 <= nxt_code <= 0x39:
                                    fl.has_other_2byte_digit = True
                                else:
                                    fl.has_2byte_alpha = True
                    if (
                        nxt in seven_bit_cs
                        and pos + 3 < n
                        and s[pos + 2] == "\x1b"
                        and s[pos + 3] == nxt
                    ):
                        m_run = esc_cs_run_res[nxt].match(s, pos)
                        pos = find_esc("\x1b", m_run.end() if m_run is not None else pos + 2)
                        continue
                pos = find_esc("\x1b", pos + 1)

        search_non_esc = _NON_ESC_CTRL_RE.search
        c1_run_res = _C1_RUN_RES
        j = 0
        while j < n:
            m_ne = search_non_esc(s, j)
            if m_ne is None:
                break
            p_ne = m_ne.start()
            ch_ne = s[p_ne]
            code_ne = _ord(ch_ne)
            if code_ne == 0x9B:
                fl.has_ansi = True
                fl.has_c1_ansi = True
                if not (fl.has_preservable_csi and fl.has_non_sgr_csi):
                    p_csi, ns_csi = _inspect_csi_at(s, p_ne + 1)
                    if p_csi:
                        fl.has_preservable_csi = True
                    if ns_csi:
                        fl.has_non_sgr_csi = True
                j = p_ne + 1
            elif code_ne in c1_cs:
                fl.has_ansi = True
                fl.has_c1_ansi = True
                fl.cs_mask |= c1_cs[code_ne]
                if p_ne + 1 < n and s[p_ne + 1] == ch_ne:
                    m_run = c1_run_res[ch_ne].match(s, p_ne)
                    j = m_run.end() if m_run is not None else p_ne + 1
                else:
                    j = p_ne + 1
            elif code_ne not in (0x0A, 0x0D, 0x09):
                fl.has_non_ansi_ctrl = True
                # Once non-ANSI control is confirmed, only C1 ANSI chars can add new flags.
                search_non_esc = _C1_ANSI_RE.search
                j = p_ne + 1
            else:
                j = p_ne + 1
        return fl

    h = _FNV_OFFSET_64
    prime = _FNV_PRIME_64
    mask64 = _MASK_64

    for m in _CTRL_OR_REPL_RE.finditer(s):
        i = m.start()
        ch = s[i]
        code = _ord(ch)
        if compute_sig:
            h = (((h ^ ((1 << 56) ^ code)) * prime) & mask64)
            h = (((h ^ ((os_[i] << 32) ^ oe_[i])) * prime) & mask64)
        if code == 0x1B:
            fl.has_ansi = True
            fl.has_esc = True
            if i + 1 < n:
                nxt = s[i + 1]
                nxt_code = _ord(nxt)
                if nxt == "[":
                    if not (fl.has_preservable_csi and fl.has_non_sgr_csi):
                        p_csi, ns_csi = _inspect_csi_at(s, i + 2)
                        if p_csi:
                            fl.has_preservable_csi = True
                        if ns_csi:
                            fl.has_non_sgr_csi = True
                    if compute_sig:
                        h = (((h ^ ((2 << 56) ^ nxt_code)) * prime) & mask64)
                        h = (((h ^ ((os_[i + 1] << 32) ^ oe_[i + 1])) * prime) & mask64)
                        j = i + 2
                        while j < n and 0x30 <= _ord(s[j]) <= 0x3F:
                            h = (((h ^ ((3 << 56) ^ _ord(s[j]))) * prime) & mask64)
                            h = (((h ^ ((os_[j] << 32) ^ oe_[j])) * prime) & mask64)
                            j += 1
                        while j < n and 0x20 <= _ord(s[j]) <= 0x2F:
                            h = (((h ^ ((4 << 56) ^ _ord(s[j]))) * prime) & mask64)
                            h = (((h ^ ((os_[j] << 32) ^ oe_[j])) * prime) & mask64)
                            j += 1
                        if j < n and 0x40 <= _ord(s[j]) <= 0x7E:
                            h = (((h ^ ((5 << 56) ^ _ord(s[j]))) * prime) & mask64)
                            h = (((h ^ ((os_[j] << 32) ^ oe_[j])) * prime) & mask64)
                elif 0x20 <= nxt_code <= 0x2F:
                    j = i + 1
                    limit = i + 1 + _MAX_ESC_NF_INTERMEDIATES
                    if limit > n:
                        limit = n
                    while j < limit and 0x20 <= _ord(s[j]) <= 0x2F:
                        if compute_sig:
                            h = (((h ^ ((6 << 56) ^ _ord(s[j]))) * prime) & mask64)
                            h = (((h ^ ((os_[j] << 32) ^ oe_[j])) * prime) & mask64)
                        j += 1
                    if j < n and 0x30 <= _ord(s[j]) <= 0x7E:
                        c_fin = _ord(s[j])
                        fl.has_nf_esc = True
                        if compute_sig:
                            h = (((h ^ ((7 << 56) ^ c_fin)) * prime) & mask64)
                            h = (((h ^ ((os_[j] << 32) ^ oe_[j])) * prime) & mask64)
                else:
                    if compute_sig:
                        h = (((h ^ ((8 << 56) ^ nxt_code)) * prime) & mask64)
                        h = (((h ^ ((os_[i + 1] << 32) ^ oe_[i + 1])) * prime) & mask64)
                    k7 = seven_bit_cs.get(nxt, _CS_KIND_NONE)
                    if k7 != _CS_KIND_NONE:
                        fl.cs_mask |= k7
                    elif (
                        0x30 <= nxt_code <= 0x7E
                        and nxt not in non_2byte
                        and (
                            (0x30 <= nxt_code <= 0x39)
                            or (0x41 <= nxt_code <= 0x5A)
                            or (0x61 <= nxt_code <= 0x7A)
                            or nxt_code == 0x5F
                        )
                    ):
                        fl.has_2byte_ident = True
                        if nxt in ("7", "8"):
                            fl.has_vt100_digit = True
                        elif 0x30 <= nxt_code <= 0x39:
                            fl.has_other_2byte_digit = True
                        else:
                            fl.has_2byte_alpha = True
        elif code == 0x9B:
            fl.has_ansi = True
            fl.has_c1_ansi = True
            if not (fl.has_preservable_csi and fl.has_non_sgr_csi):
                p_csi, ns_csi = _inspect_csi_at(s, i + 1)
                if p_csi:
                    fl.has_preservable_csi = True
                if ns_csi:
                    fl.has_non_sgr_csi = True
            if compute_sig:
                j = i + 1
                while j < n and 0x30 <= _ord(s[j]) <= 0x3F:
                    h = (((h ^ ((9 << 56) ^ _ord(s[j]))) * prime) & mask64)
                    h = (((h ^ ((os_[j] << 32) ^ oe_[j])) * prime) & mask64)
                    j += 1
                while j < n and 0x20 <= _ord(s[j]) <= 0x2F:
                    h = (((h ^ ((10 << 56) ^ _ord(s[j]))) * prime) & mask64)
                    h = (((h ^ ((os_[j] << 32) ^ oe_[j])) * prime) & mask64)
                    j += 1
                if j < n and 0x40 <= _ord(s[j]) <= 0x7E:
                    h = (((h ^ ((11 << 56) ^ _ord(s[j]))) * prime) & mask64)
                    h = (((h ^ ((os_[j] << 32) ^ oe_[j])) * prime) & mask64)
        elif code in c1_cs:
            fl.has_ansi = True
            fl.has_c1_ansi = True
            fl.cs_mask |= c1_cs[code]
        elif code not in (0x0A, 0x0D, 0x09):
            fl.has_non_ansi_ctrl = True

    fl.ctrl_sig = h
    return fl


def _strip_text_only(
    s: str,
    strip_all_controls: bool,
    cs_mode: int,
    unwrap_kind: int,
    strip_intro_2byte: bool,
    mode_2byte: int,
    *,
    preserve_mode: int = _PRESERVE_NONE,
) -> tuple[str, bool, bool]:
    """Fast zero-array control-stripping pre-check returning ``(stripped, changed, consumed_gt1)``."""
    n = len(s)
    find_esc = s.find
    other_search = _NON_ESC_ANSI_OR_CTRL_RE.search if strip_all_controls else _C1_ANSI_RE.search
    esc_pos = find_esc("\x1b", 0)
    m_other = other_search(s, 0)
    other_pos = m_other.start() if m_other is not None else -1
    if esc_pos == -1 and other_pos == -1:
        return s, False, False

    out_chunks: list[str] = []
    append_chunk = out_chunks.append
    osc_wm = [-1, -1]
    st_wm = [-1, -1]
    seven_bit_cs = _SEVEN_BIT_CS_MAP
    c1_cs = _C1_CS_MAP
    c1_run_res = _C1_RUN_RES
    esc_cs_run_res = _ESC_CS_RUN_RES
    consumed_gt1 = False
    i = 0

    while esc_pos != -1 or other_pos != -1:
        if esc_pos != -1 and (other_pos == -1 or esc_pos < other_pos):
            pos = esc_pos
            if pos > i:
                append_chunk(s[i:pos])
            if pos + 1 < n and s[pos + 1] in seven_bit_cs:
                nxt = s[pos + 1]
                cs_kind = seven_bit_cs[nxt]
                if pos + 3 < n and s[pos + 2] == "\x1b" and s[pos + 3] == nxt:
                    m_run = esc_cs_run_res[nxt].match(s, pos)
                    run_end = m_run.end() if m_run is not None else pos + 2
                    run_pairs = (run_end - pos) >> 1
                    if cs_mode == _CS_STRIP_NONE or (
                        cs_mode == _CS_STRIP_SELECTIVE and cs_kind == unwrap_kind
                    ):
                        if strip_intro_2byte:
                            i = run_end
                            consumed_gt1 = True
                        else:
                            append_chunk(nxt * run_pairs)
                            i = run_end
                    else:
                        if run_pairs > 1:
                            append_chunk(nxt * (run_pairs - 1))
                        last_pos = run_end - 2
                        i = _consume_ansi(
                            s,
                            last_pos,
                            cs_mode,
                            unwrap_kind,
                            strip_intro_2byte,
                            mode_2byte,
                            osc_wm,
                            st_wm,
                        )
                        if i > last_pos + 1:
                            consumed_gt1 = True
                elif cs_mode == _CS_STRIP_NONE or (
                    cs_mode == _CS_STRIP_SELECTIVE and cs_kind == unwrap_kind
                ):
                    if strip_intro_2byte:
                        i = pos + 2
                        consumed_gt1 = True
                    else:
                        i = pos + 1
                elif (
                    cs_mode == _CS_STRIP_ALL
                    and pos + 2 < n
                    and s[pos + 2] == "\x1b"
                    and (pos + 3 >= n or s[pos + 3] != "\\")
                ):
                    i = pos + 1
                else:
                    i = _consume_ansi(
                        s,
                        pos,
                        cs_mode,
                        unwrap_kind,
                        strip_intro_2byte,
                        mode_2byte,
                        osc_wm,
                        st_wm,
                    )
                    if i > pos + 1:
                        consumed_gt1 = True
            else:
                i = _consume_ansi(
                    s,
                    pos,
                    cs_mode,
                    unwrap_kind,
                    strip_intro_2byte,
                    mode_2byte,
                    osc_wm,
                    st_wm,
                    preserve_mode=preserve_mode,
                )
                if i > pos + 1:
                    consumed_gt1 = True
        else:
            pos = other_pos
            if pos > i:
                append_chunk(s[i:pos])
            ch_pos = s[pos]
            code = ord(ch_pos)
            if code == 0x9B:
                i = _consume_ansi(
                    s,
                    pos,
                    cs_mode,
                    unwrap_kind,
                    strip_intro_2byte,
                    mode_2byte,
                    osc_wm,
                    st_wm,
                    preserve_mode=preserve_mode,
                )
                if i > pos + 1:
                    consumed_gt1 = True
            elif code in c1_cs:
                c1_kind = c1_cs[code]
                if pos + 1 < n and s[pos + 1] == ch_pos:
                    m_run = c1_run_res[ch_pos].match(s, pos)
                    run_end = m_run.end() if m_run is not None else pos + 1
                    if cs_mode == _CS_STRIP_NONE or (
                        cs_mode == _CS_STRIP_SELECTIVE and c1_kind == unwrap_kind
                    ):
                        i = run_end
                    else:
                        last_pos = run_end - 1
                        i = _consume_ansi(
                            s,
                            last_pos,
                            cs_mode,
                            unwrap_kind,
                            strip_intro_2byte,
                            mode_2byte,
                            osc_wm,
                            st_wm,
                        )
                        if i > last_pos + 1:
                            consumed_gt1 = True
                elif cs_mode == _CS_STRIP_NONE or (
                    cs_mode == _CS_STRIP_SELECTIVE and c1_kind == unwrap_kind
                ):
                    i = pos + 1
                else:
                    i = _consume_ansi(
                        s,
                        pos,
                        cs_mode,
                        unwrap_kind,
                        strip_intro_2byte,
                        mode_2byte,
                        osc_wm,
                        st_wm,
                    )
                    if i > pos + 1:
                        consumed_gt1 = True
            else:
                m_ctrl = _NON_ANSI_CTRL_RUN_RE.match(s, pos)
                i = m_ctrl.end() if m_ctrl is not None else pos + 1

        if i >= n:
            break
        if esc_pos != -1 and esc_pos < i:
            esc_pos = find_esc("\x1b", i)
        if other_pos != -1 and other_pos < i:
            m_other = other_search(s, i)
            other_pos = m_other.start() if m_other is not None else -1

    if i < n:
        append_chunk(s[i:])
    if not out_chunks:
        return "", True, consumed_gt1
    return "".join(out_chunks), True, consumed_gt1


def _strip_mapped_controls(
    view: _MappedView,
    strip_all_controls: bool,
    cs_mode: int,
    unwrap_kind: int,
    strip_intro_2byte: bool,
    mode_2byte: int,
    *,
    esc_only_fast: bool = False,
    preserve_mode: int = _PRESERVE_NONE,
) -> tuple[_MappedView | None, bool, bool]:
    s = view.text
    in_starts = view.orig_starts
    in_ends = view.orig_ends
    in_levels = view.bs_level
    n = len(s)

    find_esc = s.find
    esc_pos = find_esc("\x1b", 0)
    if esc_only_fast:
        other_search = None
        other_pos = -1
    else:
        other_search = _NON_ESC_ANSI_OR_CTRL_RE.search if strip_all_controls else _C1_ANSI_RE.search
        m_other = other_search(s, 0)
        other_pos = m_other.start() if m_other is not None else -1

    if esc_pos == -1 and other_pos == -1:
        return None, False, False

    out_chunks: list[str] = []
    out_starts = array("i")
    out_ends = array("i")
    out_levels = array("i")
    itemsize = in_starts.itemsize
    mv_starts = memoryview(in_starts).cast("B")
    mv_ends = memoryview(in_ends).cast("B")
    mv_levels = memoryview(in_levels).cast("B")
    append_chunk = out_chunks.append
    append_s = out_starts.append
    append_e = out_ends.append
    append_l = out_levels.append
    extend_s = out_starts.extend
    extend_e = out_ends.extend
    extend_l = out_levels.extend
    frombytes_s = out_starts.frombytes
    frombytes_e = out_ends.frombytes
    frombytes_l = out_levels.frombytes
    osc_wm = [-1, -1]
    st_wm = [-1, -1]
    seven_bit_cs = _SEVEN_BIT_CS_MAP
    c1_cs = _C1_CS_MAP
    c1_run_res = _C1_RUN_RES
    esc_cs_run_res = _ESC_CS_RUN_RES
    consumed_gt1 = False
    i = 0

    while esc_pos != -1 or other_pos != -1:
        if esc_pos != -1 and (other_pos == -1 or esc_pos < other_pos):
            pos = esc_pos
            if pos > i:
                if pos - i == 1:
                    append_chunk(s[i])
                    append_s(in_starts[i])
                    append_e(in_ends[i])
                    append_l(in_levels[i])
                else:
                    append_chunk(s[i:pos])
                    b0 = i * itemsize
                    b1 = pos * itemsize
                    frombytes_s(mv_starts[b0:b1])
                    frombytes_e(mv_ends[b0:b1])
                    frombytes_l(mv_levels[b0:b1])
            if pos + 1 < n and s[pos + 1] in seven_bit_cs:
                nxt = s[pos + 1]
                cs_kind = seven_bit_cs[nxt]
                if pos + 3 < n and s[pos + 2] == "\x1b" and s[pos + 3] == nxt:
                    m_run = esc_cs_run_res[nxt].match(s, pos)
                    run_end = m_run.end() if m_run is not None else pos + 2
                    run_pairs = (run_end - pos) >> 1
                    if cs_mode == _CS_STRIP_NONE or (
                        cs_mode == _CS_STRIP_SELECTIVE and cs_kind == unwrap_kind
                    ):
                        if strip_intro_2byte:
                            i = run_end
                            consumed_gt1 = True
                        else:
                            append_chunk(nxt * run_pairs)
                            extend_s(in_starts[pos + 1 : run_end : 2])
                            extend_e(in_ends[pos + 1 : run_end : 2])
                            extend_l(in_levels[pos + 1 : run_end : 2])
                            i = run_end
                    else:
                        if run_pairs > 1:
                            keep_stop = run_end - 2
                            append_chunk(nxt * (run_pairs - 1))
                            extend_s(in_starts[pos + 1 : keep_stop : 2])
                            extend_e(in_ends[pos + 1 : keep_stop : 2])
                            extend_l(in_levels[pos + 1 : keep_stop : 2])
                        last_pos = run_end - 2
                        i = _consume_ansi(
                            s,
                            last_pos,
                            cs_mode,
                            unwrap_kind,
                            strip_intro_2byte,
                            mode_2byte,
                            osc_wm,
                            st_wm,
                        )
                        if i > last_pos + 1:
                            consumed_gt1 = True
                elif cs_mode == _CS_STRIP_NONE or (
                    cs_mode == _CS_STRIP_SELECTIVE and cs_kind == unwrap_kind
                ):
                    if strip_intro_2byte:
                        i = pos + 2
                        consumed_gt1 = True
                    else:
                        i = pos + 1
                elif (
                    cs_mode == _CS_STRIP_ALL
                    and pos + 2 < n
                    and s[pos + 2] == "\x1b"
                    and (pos + 3 >= n or s[pos + 3] != "\\")
                ):
                    i = pos + 1
                else:
                    i = _consume_ansi(
                        s,
                        pos,
                        cs_mode,
                        unwrap_kind,
                        strip_intro_2byte,
                        mode_2byte,
                        osc_wm,
                        st_wm,
                    )
                    if i > pos + 1:
                        consumed_gt1 = True
            else:
                i = _consume_ansi(
                    s,
                    pos,
                    cs_mode,
                    unwrap_kind,
                    strip_intro_2byte,
                    mode_2byte,
                    osc_wm,
                    st_wm,
                    preserve_mode=preserve_mode,
                )
                if i > pos + 1:
                    consumed_gt1 = True
        else:
            pos = other_pos
            if pos > i:
                if pos - i == 1:
                    append_chunk(s[i])
                    append_s(in_starts[i])
                    append_e(in_ends[i])
                    append_l(in_levels[i])
                else:
                    append_chunk(s[i:pos])
                    b0 = i * itemsize
                    b1 = pos * itemsize
                    frombytes_s(mv_starts[b0:b1])
                    frombytes_e(mv_ends[b0:b1])
                    frombytes_l(mv_levels[b0:b1])
            ch_pos = s[pos]
            code = ord(ch_pos)
            if code == 0x9B:
                i = _consume_ansi(
                    s,
                    pos,
                    cs_mode,
                    unwrap_kind,
                    strip_intro_2byte,
                    mode_2byte,
                    osc_wm,
                    st_wm,
                    preserve_mode=preserve_mode,
                )
                if i > pos + 1:
                    consumed_gt1 = True
            elif code in c1_cs:
                c1_kind = c1_cs[code]
                if pos + 1 < n and s[pos + 1] == ch_pos:
                    m_run = c1_run_res[ch_pos].match(s, pos)
                    run_end = m_run.end() if m_run is not None else pos + 1
                    if cs_mode == _CS_STRIP_NONE or (
                        cs_mode == _CS_STRIP_SELECTIVE and c1_kind == unwrap_kind
                    ):
                        i = run_end
                    else:
                        last_pos = run_end - 1
                        i = _consume_ansi(
                            s,
                            last_pos,
                            cs_mode,
                            unwrap_kind,
                            strip_intro_2byte,
                            mode_2byte,
                            osc_wm,
                            st_wm,
                        )
                        if i > last_pos + 1:
                            consumed_gt1 = True
                elif cs_mode == _CS_STRIP_NONE or (
                    cs_mode == _CS_STRIP_SELECTIVE and c1_kind == unwrap_kind
                ):
                    i = pos + 1
                else:
                    i = _consume_ansi(
                        s,
                        pos,
                        cs_mode,
                        unwrap_kind,
                        strip_intro_2byte,
                        mode_2byte,
                        osc_wm,
                        st_wm,
                    )
                    if i > pos + 1:
                        consumed_gt1 = True
            else:
                m_ctrl = _NON_ANSI_CTRL_RUN_RE.match(s, pos)
                i = m_ctrl.end() if m_ctrl is not None else pos + 1

        if i >= n:
            break
        if esc_pos != -1 and esc_pos < i:
            esc_pos = find_esc("\x1b", i)
        if other_pos != -1 and other_pos < i and other_search is not None:
            m_other = other_search(s, i)
            other_pos = m_other.start() if m_other is not None else -1

    if i < n:
        if n - i == 1:
            append_chunk(s[i])
            append_s(in_starts[i])
            append_e(in_ends[i])
            append_l(in_levels[i])
        else:
            append_chunk(s[i:])
            b0 = i * itemsize
            frombytes_s(mv_starts[b0:])
            frombytes_e(mv_ends[b0:])
            frombytes_l(mv_levels[b0:])

    if not out_chunks:
        return None, True, consumed_gt1
    return _MappedView("".join(out_chunks), out_starts, out_ends, out_levels), True, consumed_gt1


class _ViewDedupSet:
    """Exact `(text, orig_starts, orig_ends, bs_level)` dedup set with `rem_passes` tracking."""

    __slots__ = ("_by_text", "rem_passes")

    def __init__(self) -> None:
        self._by_text: dict[str, list[int]] = {}
        self.rem_passes: list[int] = []

    def add_if_new(self, views: list[_MappedView], view: _MappedView) -> tuple[int, bool]:
        bucket = self._by_text.get(view.text)
        if bucket is not None:
            for existing_idx in bucket:
                ex = views[existing_idx]
                if (
                    ex.orig_starts == view.orig_starts
                    and ex.orig_ends == view.orig_ends
                    and ex.bs_level == view.bs_level
                ):
                    return existing_idx, False
        new_idx = len(views)
        views.append(view)
        if bucket is None:
            self._by_text[view.text] = [new_idx]
        else:
            bucket.append(new_idx)
        self.rem_passes.append(-1)
        return new_idx, True

    def backfill_rem_passes(self, chain: list[int], last_rem: int) -> None:
        if last_rem < 0 or not chain:
            return
        last_pos = len(chain) - 1
        rem_passes = self.rem_passes
        rem_len = len(rem_passes)
        for k, view_idx in enumerate(chain):
            if 0 <= view_idx < rem_len:
                rem_passes[view_idx] = (last_pos - k) + last_rem


def _append_bounded_decodes(
    views: list[_MappedView],
    seen: _ViewDedupSet,
    passes_spent: list[int],
    start_idx: int,
    start_view: _MappedView,
    base_spent: int,
    max_total_passes: int = MAX_DECODE_PASSES,
    new_indices_out: list[int] | None = None,
    derived_chars_counter: list[int] | None = None,
) -> bool:
    remaining = max_total_passes - base_spent
    if remaining <= 0:
        if ("\\" in start_view.text or "%" in start_view.text) and _has_decodable_escape(start_view.text):
            probe, probe_changed = _decode_one_text_pass(start_view.text)
            if probe_changed and probe != start_view.text:
                if 0 <= start_idx < len(seen.rem_passes):
                    seen.rem_passes[start_idx] = 1
                return True
        if 0 <= start_idx < len(seen.rem_passes) and seen.rem_passes[start_idx] < 0:
            seen.rem_passes[start_idx] = 0
        return False

    current = start_view
    chain: list[int] = [start_idx] if start_idx >= 0 else []

    for pass_num in range(1, remaining + 1):
        if "\\" not in current.text and "%" not in current.text:
            seen.backfill_rem_passes(chain, 0)
            return False
        if not _has_decodable_escape(current.text):
            seen.backfill_rem_passes(chain, 0)
            return False
        nxt, changed = _decode_one_mapped_pass(current, base_spent + pass_num)
        if not changed or nxt.text == current.text:
            seen.backfill_rem_passes(chain, 0)
            return False
        idx, added = seen.add_if_new(views, nxt)
        if added:
            passes_spent.append(base_spent + pass_num)
            if new_indices_out is not None:
                new_indices_out.append(idx)
            if len(views) > MAX_MAPPED_VIEWS:
                return True
            if derived_chars_counter is not None:
                derived_chars_counter[0] += len(nxt.text)
                if derived_chars_counter[0] > MAX_DERIVED_VIEW_CHARS:
                    return True
            chain.append(idx)
        else:
            if base_spent + pass_num > passes_spent[idx]:
                passes_spent[idx] = base_spent + pass_num
            tail_rem = seen.rem_passes[idx]
            if tail_rem >= 0:
                seen.backfill_rem_passes(chain, tail_rem + 1)
                return pass_num + tail_rem > remaining
            chain.append(idx)
        current = nxt
        if pass_num == remaining and _has_decodable_escape(current.text):
            probe, probe_changed = _decode_one_text_pass(current.text)
            if probe_changed and probe != current.text:
                seen.backfill_rem_passes(chain, 1)
                return True

    seen.backfill_rem_passes(chain, 0)
    return False


def _has_auth_lead(s: str) -> bool:
    low = s.lower()
    return (
        "bearer" in low
        or "basic" in low
        or "token" in low
        or "hmac-sha256" in low
    )


def _has_v1_lead(s: str) -> bool:
    return ("v" in s or "V" in s) and "v1" in s.lower()


def _has_cred_lead(s: str) -> bool:
    if "_" not in s:
        return False
    low = s.lower()
    for prefix in CREDENTIAL_PREFIXES:
        if prefix in low:
            return True
    return False


def _has_any_builtin_lead(s: str) -> bool:
    low = s.lower()
    if (
        "bearer" in low
        or "basic" in low
        or "token" in low
        or "hmac-sha256" in low
        or "v1" in low
    ):
        return True
    if "_" in low:
        for prefix in CREDENTIAL_PREFIXES:
            if prefix in low:
                return True
    return False


def _is_sound_prefilter_challenge_param(
    s: str,
    scheme_pos: int,
    inner: int,
    core_end: int,
    *,
    simple_dq_count: int = -1,
) -> bool:
    """Sound prefilter check matching strictly exempted RFC 9110 Basic/Bearer challenge parameters."""
    n = len(s)
    eq_lim = min(core_end, inner + _MAX_CHALLENGE_PARAM_LEN + 1)
    eq_idx = s.find("=", inner, eq_lim)
    if eq_idx <= inner:
        return False
    if eq_idx + 1 < n and s[eq_idx + 1] == "=":
        return False
    if s[inner:eq_idx].lower() not in CHALLENGE_PARAM_NAMES:
        return False

    # Unquoted challenge param (e.g. Basic realm=Paymos, Bearer error=invalid_token):
    # quote-independent in _is_rfc9110_challenge_param_at.
    if eq_idx + 1 < core_end:
        return _is_strict_unquoted_challenge_value(s, eq_idx + 1, core_end)

    # Quoted challenge param with '"' ONLY when caller proved raw and base views have zero
    # "'", "\r", "\n", '\"', zero decoded '"', and identical '"' counts, AND stripped view
    # still has zero '\"', identical '"' count, and even '"' count before scheme_pos.
    if (
        simple_dq_count <= 0
        or core_end >= n
        or s[core_end] != '"'
        or '\\"' in s
        or s.count('"') != simple_dq_count
        or (s.count('"', 0, scheme_pos) & 1) != 0
    ):
        return False

    val_start = core_end + 1
    if val_start >= n or s[val_start] in _CHALLENGE_VALUE_BAD_START:
        return False

    scan_limit = min(n, val_start + _MAX_CHALLENGE_VALUE_LEN)
    p = val_start
    found_close = -1
    while p < scan_limit:
        c = s[p]
        code = ord(c)
        if code <= 0x1F or code >= 0x7F or c in ("{", "}", "[", "]", "\\", "%"):
            return False
        if c == '"':
            found_close = p
            break
        p += 1
    if found_close <= val_start:
        return False
    after_close = found_close + 1
    if after_close < n and s[after_close] not in _CHALLENGE_AFTER_CLOSE_OK:
        return False
    return True


def _has_plausible_auth_candidate(
    s: str,
    low: str,
    *,
    simple_dq_count: int = -1,
) -> bool:
    n = len(s)
    if len(low) != n:
        return True
    for scheme, slen in (("bearer", 6), ("basic", 5), ("token", 5), ("hmac-sha256", 11)):
        pos = low.find(scheme, 0)
        while pos != -1:
            ws = pos + slen
            if ws < n and (s[ws] in _AUTH_SEPARATORS or s[ws] == ":"):
                while ws < n and (s[ws] in _AUTH_SEPARATORS or s[ws] == ":"):
                    ws += 1
                if ws < n:
                    q = s[ws] if s[ws] in ('"', "'") else ""
                    inner = ws + 1 if q else ws
                    if inner < n and not _is_adjacent_auth_scheme(s, inner):
                        end = inner
                        while end < n:
                            if q and s[end] == q:
                                break
                            if s.startswith(REDACTED, end):
                                end += len(REDACTED)
                            elif _is_credential_body_char(s[end]):
                                end += 1
                            elif s[end] == "\\" and end + 1 < n and s[end + 1] == "/":
                                end += 2
                            else:
                                break
                        core_end = end
                        if end == n or not _is_credential_body_char(s[end]):
                            while core_end > inner and s[core_end - 1] == ".":
                                core_end -= 1
                        if core_end > inner:
                            if (
                                not q
                                and scheme in ("basic", "bearer")
                                and _is_sound_prefilter_challenge_param(
                                    s,
                                    pos,
                                    inner,
                                    core_end,
                                    simple_dq_count=simple_dq_count,
                                )
                            ):
                                pos = low.find(scheme, pos + slen)
                                continue
                            tok = s[inner:core_end]
                            if not _is_redacted_placeholder_token(tok) and not _is_auth_prose_word(tok):
                                tok_len = core_end - inner
                                if scheme == "hmac-sha256":
                                    if tok_len >= 6 or (tok_len >= 3 and ":" in tok):
                                        return True
                                elif tok_len >= 4:
                                    return True
            pos = low.find(scheme, pos + slen)
    return False


def _has_plausible_cred_candidate(s: str, low: str) -> bool:
    if "_" not in s:
        return False
    n = len(s)
    if len(low) != n:
        return True
    for prefix in CREDENTIAL_PREFIXES:
        plen = len(prefix)
        pos = low.find(prefix, 0)
        while pos != -1:
            body_start = pos + plen
            if body_start < n:
                b0 = s[body_start]
                if _is_credential_body_char(b0) or b0 == "%":
                    # Skip already-masked placeholder like pk_test_****
                    p = body_start
                    while p < n and s[p] == "*":
                        p += 1
                    if p == body_start or (p < n and (_is_credential_body_char(s[p]) or s[p] == "%")):
                        return True
            pos = low.find(prefix, pos + plen)
    return False


def _has_plausible_v1_candidate(s: str, low: str) -> bool:
    if len(low) != len(s):
        return _V1_PLAUSIBLE_RE.search(s) is not None
    pos = low.find("v1", 0)
    while pos != -1:
        if _V1_PLAUSIBLE_RE.match(s, pos) is not None:
            return True
        pos = low.find("v1", pos + 2)
    return False


def _has_plausible_builtin_candidate(
    s: str,
    *,
    simple_dq_count: int = -1,
) -> bool:
    """Tight O(N) prefilter matching only plausible auth/v1/credential candidates."""
    low = s.lower()
    if (
        "bearer" in low
        or "basic" in low
        or "token" in low
        or "hmac-sha256" in low
    ) and _has_plausible_auth_candidate(
        s,
        low,
        simple_dq_count=simple_dq_count,
    ):
        return True
    if "v1" in low and _has_plausible_v1_candidate(s, low):
        return True
    if "_" in low and _has_plausible_cred_candidate(s, low):
        return True
    return False


def _probe_text_decodes(
    stripped: str,
    remaining: int,
    explicit_matcher: _AhoCorasickMatcher | None,
    probe_cache: dict[tuple[str, int, int], tuple[bool, bool]],
    *,
    simple_dq_count: int = -1,
) -> tuple[bool, bool]:
    """Zero-array probe returning ``(needs_materialize, exceeded_budget)``."""
    if not stripped:
        return False, False
    cache_key = (stripped, remaining, simple_dq_count)
    cached = probe_cache.get(cache_key)
    if cached is not None:
        return cached
    if _has_plausible_builtin_candidate(
        stripped,
        simple_dq_count=simple_dq_count,
    ) or (explicit_matcher is not None and explicit_matcher.has_match(stripped)):
        res = (True, False)
        probe_cache[cache_key] = res
        return res
    if "\\" not in stripped and "%" not in stripped:
        res = (False, False)
        probe_cache[cache_key] = res
        return res

    # Slice tightly around the span containing escapes so unchanged 26 KB tails/prefixes
    # are not re-copied or re-scanned across 6 probe passes.
    n_s = len(stripped)
    first_pct = stripped.find("%")
    first_bs = stripped.find("\\")
    if first_pct == -1:
        first_esc = first_bs
    elif first_bs == -1:
        first_esc = first_pct
    else:
        first_esc = first_pct if first_pct < first_bs else first_bs

    last_pct = stripped.rfind("%")
    last_bs = stripped.rfind("\\")
    last_esc = last_pct if last_pct > last_bs else last_bs

    max_pat_len = explicit_matcher.max_pattern_length if explicit_matcher is not None else 0
    pad = max(64, max_pat_len + 16)
    esc_tail = last_esc + 16
    if last_bs == last_esc and last_bs + 2 < n_s and stripped[last_bs + 1] in ("u", "U") and stripped[last_bs + 2] == "{":
        close_b = stripped.find("}", last_bs + 3)
        if close_b != -1:
            esc_tail = close_b + 1
    stripped_dq_preserved = (
        simple_dq_count > 0
        and '\\"' not in stripped
        and stripped.count('"') == simple_dq_count
    )
    win_start = max(0, first_esc - pad)
    win_end = min(n_s, esc_tail + pad)
    if (
        stripped_dq_preserved
        and win_end < n_s
        and (stripped.count('"', 0, win_start) & 1) == 0
        and (stripped.count('"', win_start, win_end) & 1) == 1
    ):
        close_q = stripped.find('"', win_end, min(n_s, win_end + _MAX_CHALLENGE_VALUE_LEN + 4))
        if close_q != -1:
            win_end = min(n_s, close_q + 2)
    probe_slice = stripped if (win_start == 0 and win_end == n_s) else stripped[win_start:win_end]

    if remaining <= 0:
        if _has_decodable_escape(probe_slice):
            probe, pch = _decode_one_text_pass(probe_slice)
            if pch and probe != probe_slice:
                res = (False, True)
                probe_cache[cache_key] = res
                return res
        res = (False, False)
        probe_cache[cache_key] = res
        return res

    slice_simple_dq = (
        probe_slice.count('"')
        if (
            stripped_dq_preserved
            and (stripped.count('"', 0, win_start) & 1) == 0
        )
        else -1
    )
    cur = probe_slice
    for step in range(1, remaining + 1):
        if "\\" not in cur and "%" not in cur:
            break
        if not _has_decodable_escape(cur):
            break
        nxt, ch = _decode_one_text_pass(cur)
        if not ch or nxt == cur:
            break
        cur = nxt
        cur_simple_dq = (
            slice_simple_dq
            if (
                slice_simple_dq > 0
                and cur.count('"') == slice_simple_dq
                and "'" not in cur
                and "\n" not in cur
                and "\r" not in cur
                and '\\"' not in cur
            )
            else -1
        )
        if (
            (slice_simple_dq > 0 and cur.count('"') != slice_simple_dq)
            or _CTRL_OR_REPL_RE.search(cur) is not None
            or _has_plausible_builtin_candidate(cur, simple_dq_count=cur_simple_dq)
            or (explicit_matcher is not None and explicit_matcher.has_match(cur))
        ):
            res = (True, False)
            probe_cache[cache_key] = res
            return res
        if step == remaining and _has_decodable_escape(cur):
            probe, pch = _decode_one_text_pass(cur)
            if pch and probe != cur:
                res = (False, True)
                probe_cache[cache_key] = res
                return res

    res = (False, False)
    probe_cache[cache_key] = res
    return res


def _build_mapped_views(
    text: str,
    *,
    include_control_views: bool = True,
    explicit_matcher: _AhoCorasickMatcher | None = None,
) -> tuple[list[_MappedView], bool]:
    initial = _build_initial_view(text)
    views: list[_MappedView] = []
    seen = _ViewDedupSet()
    passes_spent: list[int] = []
    initial_idx, _ = seen.add_if_new(views, initial)
    passes_spent.append(0)

    if "\\" in text or "%" in text:
        if _append_bounded_decodes(views, seen, passes_spent, initial_idx, initial, 0, MAX_DECODE_PASSES):
            return views, True
    else:
        seen.rem_passes[initial_idx] = 0

    if not include_control_views:
        return views, False

    base_count = len(views)
    need_sig = base_count > 2
    initial_flags = [_inspect_view_control_flags(views[i], compute_sig=need_sig) for i in range(base_count)]

    # Seed bounded worklist with fully decoded view first, raw view (if distinct), and
    # both endpoints of every contiguous ctrl_sig run so every control-transition pass is kept.
    worklist: deque[tuple[int, int]] = deque()
    queued_pairs: set[tuple[int, int]] = set()
    flags_cache: dict[int, _ViewControlFlags] = {i: initial_flags[i] for i in range(base_count)}

    def _enqueue_work(v_idx: int, spent: int) -> None:
        key = (v_idx, spent)
        if key not in queued_pairs:
            queued_pairs.add(key)
            worklist.append(key)

    _enqueue_work(base_count - 1, passes_spent[base_count - 1])
    if base_count > 1:
        _enqueue_work(0, passes_spent[0])
    for mid in range(1, base_count - 1):
        sig = initial_flags[mid].ctrl_sig
        if sig != initial_flags[mid - 1].ctrl_sig or sig != initial_flags[mid + 1].ctrl_sig:
            _enqueue_work(mid, passes_spent[mid])

    probe_cache: dict[tuple[str, int, int], tuple[bool, bool]] = {}
    derived_chars_counter: list[int] = [0]
    raw_dq_count = text.count('"')
    raw_quote_simple = (
        raw_dq_count > 0
        and '\\"' not in text
        and "'" not in text
        and "\n" not in text
        and "\r" not in text
    )

    def _queue_newly_decoded_controls(candidate_text: str, newly_added: list[int]) -> None:
        if not newly_added:
            return
        cand_has_ctrl = _CTRL_OR_REPL_RE.search(candidate_text) is not None
        need_chain_sig = len(newly_added) > 2
        chain_flags = [
            _inspect_view_control_flags(views[d_idx], compute_sig=need_chain_sig)
            for d_idx in newly_added
        ]
        for pos_in_chain, d_idx in enumerate(newly_added):
            d_fl = chain_flags[pos_in_chain]
            flags_cache[d_idx] = d_fl
            if not d_fl.has_ansi and not d_fl.has_non_ansi_ctrl:
                continue
            is_endpoint = (
                pos_in_chain == len(newly_added) - 1
                or (pos_in_chain == 0 and not cand_has_ctrl)
                or (
                    need_chain_sig
                    and (
                        (pos_in_chain > 0 and d_fl.ctrl_sig != chain_flags[pos_in_chain - 1].ctrl_sig)
                        or (
                            pos_in_chain + 1 < len(newly_added)
                            and d_fl.ctrl_sig != chain_flags[pos_in_chain + 1].ctrl_sig
                        )
                    )
                )
            )
            if is_endpoint:
                _enqueue_work(d_idx, passes_spent[d_idx])

    def _add_derived(candidate: _MappedView | None, changed: bool, base_spent: int) -> bool:
        if not changed or candidate is None or not candidate.text:
            return False
        idx, added = seen.add_if_new(views, candidate)
        if added:
            passes_spent.append(base_spent)
            if len(views) > MAX_MAPPED_VIEWS:
                return True
            derived_chars_counter[0] += len(candidate.text)
            if derived_chars_counter[0] > MAX_DERIVED_VIEW_CHARS:
                return True
        else:
            if base_spent > passes_spent[idx]:
                passes_spent[idx] = base_spent
            tail_rem = seen.rem_passes[idx]
            if tail_rem >= 0:
                return base_spent + tail_rem > MAX_DECODE_PASSES

        if "\\" not in candidate.text and "%" not in candidate.text:
            seen.rem_passes[idx] = 0
            return False

        newly_added: list[int] = []
        exceeded = _append_bounded_decodes(
            views,
            seen,
            passes_spent,
            idx,
            candidate,
            base_spent,
            MAX_DECODE_PASSES,
            newly_added,
            derived_chars_counter,
        )
        if exceeded:
            return True
        _queue_newly_decoded_controls(candidate.text, newly_added)
        return False

    expansions = 0
    while worklist:
        idx, base_spent = worklist.popleft()
        base = views[idx]
        fl = flags_cache.get(idx)
        if fl is None:
            fl = _inspect_view_control_flags(base, compute_sig=False)
            flags_cache[idx] = fl
        if not fl.has_ansi and not fl.has_non_ansi_ctrl:
            continue

        expansions += 1
        if expansions > MAX_WORKLIST_EXPANSIONS:
            return views, True

        remaining_passes = MAX_DECODE_PASSES - base_spent
        cs_mask = fl.cs_mask
        has_cs = cs_mask != _CS_KIND_NONE
        esc_fast_ansi_only = fl.has_esc and not fl.has_c1_ansi
        esc_fast_all_ctrl = fl.has_esc and not fl.has_c1_ansi and not fl.has_non_ansi_ctrl
        base_simple_dq_count = -1
        if (
            raw_quote_simple
            and '\\"' not in base.text
            and "'" not in base.text
            and "\n" not in base.text
            and "\r" not in base.text
            and base.text.count('"') == raw_dq_count
        ):
            base_lvl = base.bs_level
            all_raw_dq = True
            qpos = base.text.find('"')
            while qpos != -1:
                if base_lvl[qpos] != 0:
                    all_raw_dq = False
                    break
                qpos = base.text.find('"', qpos + 1)
            if all_raw_dq:
                base_simple_dq_count = raw_dq_count

        def _strip_and_add(
            strip_all_controls: bool,
            cs_mode: int,
            unwrap_kind: int,
            strip_intro_2byte: bool,
            mode_2byte: int,
            *,
            esc_only_fast: bool = False,
            preserve_mode: int = _PRESERVE_NONE,
        ) -> tuple[bool, bool]:
            stripped, ch, gt1 = _strip_text_only(
                base.text,
                strip_all_controls,
                cs_mode,
                unwrap_kind,
                strip_intro_2byte,
                mode_2byte,
                preserve_mode=preserve_mode,
            )
            if not ch:
                return False, gt1
            needs_mat, probe_exc = _probe_text_decodes(
                stripped,
                remaining_passes,
                explicit_matcher,
                probe_cache,
                simple_dq_count=base_simple_dq_count,
            )
            if probe_exc:
                return True, gt1
            if not needs_mat:
                return False, gt1
            v, ch_m, gt1_m = _strip_mapped_controls(
                base,
                strip_all_controls,
                cs_mode,
                unwrap_kind,
                strip_intro_2byte,
                mode_2byte,
                esc_only_fast=esc_only_fast,
                preserve_mode=preserve_mode,
            )
            return _add_derived(v, ch_m, base_spent), gt1_m

        def _run_esc2_family(
            cs_mode: int,
            unwrap_kind: int,
            strip_intro_2byte: bool,
        ) -> bool:
            exc1, _ = _strip_and_add(
                True,
                cs_mode,
                unwrap_kind,
                strip_intro_2byte,
                _ESC2_VT100,
                esc_only_fast=esc_fast_all_ctrl,
            )
            if exc1:
                return True
            if fl.has_2byte_alpha:
                exc_all, _ = _strip_and_add(
                    True,
                    cs_mode,
                    unwrap_kind,
                    strip_intro_2byte,
                    _ESC2_ALL,
                    esc_only_fast=esc_fast_all_ctrl,
                )
                if exc_all:
                    return True
            if fl.has_other_2byte_digit:
                exc2, _ = _strip_and_add(
                    True,
                    cs_mode,
                    unwrap_kind,
                    strip_intro_2byte,
                    _ESC2_NON_ALPHA,
                    esc_only_fast=esc_fast_all_ctrl,
                )
                if exc2:
                    return True
            if fl.has_vt100_digit:
                exc3, _ = _strip_and_add(
                    True,
                    cs_mode,
                    unwrap_kind,
                    strip_intro_2byte,
                    _ESC2_NON_IDENT,
                    esc_only_fast=esc_fast_all_ctrl,
                )
                if exc3:
                    return True
            return False

        # Mode 1: Full ANSI strip (CSI/nF/terminated control strings/all 2-byte ESC).
        mode1_bare_only = False
        if fl.has_ansi:
            exc, mode1_consumed_gt1 = _strip_and_add(
                False,
                _CS_STRIP_ALL,
                _CS_KIND_NONE,
                False,
                _ESC2_ALL,
                esc_only_fast=esc_fast_ansi_only,
            )
            mode1_bare_only = (not fl.has_non_ansi_ctrl) and (not mode1_consumed_gt1)
            if exc:
                return views, True

        # Mode 2: Full ANSI + all C0/C1/DEL/lone-surrogate/replacement controls.
        mode2_bare_only = False
        if fl.has_non_ansi_ctrl:
            exc, mode2_consumed_gt1 = _strip_and_add(
                True, _CS_STRIP_ALL, _CS_KIND_NONE, False, _ESC2_ALL
            )
            mode2_bare_only = not mode2_consumed_gt1
            if exc:
                return views, True

        # Mode 3a/3b/3c: 2-byte ESC preservation modes.
        if fl.has_2byte_ident:
            exc, _ = _strip_and_add(
                True,
                _CS_STRIP_ALL,
                _CS_KIND_NONE,
                False,
                _ESC2_NON_IDENT,
                esc_only_fast=esc_fast_all_ctrl,
            )
            if exc:
                return views, True
        if fl.has_vt100_digit:
            exc, _ = _strip_and_add(
                True,
                _CS_STRIP_ALL,
                _CS_KIND_NONE,
                False,
                _ESC2_VT100,
                esc_only_fast=esc_fast_all_ctrl,
            )
            if exc:
                return views, True
        if fl.has_other_2byte_digit:
            exc, _ = _strip_and_add(
                True,
                _CS_STRIP_ALL,
                _CS_KIND_NONE,
                False,
                _ESC2_NON_ALPHA,
                esc_only_fast=esc_fast_all_ctrl,
            )
            if exc:
                return views, True

        # Mode 3d: 5-bit selective control-string unwrap when >= 2 distinct kinds appear.
        if cs_mask.bit_count() >= 2:
            for target_kind in _ALL_CS_KINDS:
                if (cs_mask & target_kind) == 0:
                    continue
                if _run_esc2_family(_CS_STRIP_SELECTIVE, target_kind, True):
                    return views, True
            for ident_kind in _IDENT_INTRO_CS_KINDS:
                if (cs_mask & ident_kind) == 0:
                    continue
                if _run_esc2_family(_CS_STRIP_SELECTIVE, ident_kind, False):
                    return views, True

        # Mode 4: Unwrap all control strings stripping 2-byte introducers.
        # Skip if C1-only and Mode 1/2 already stripped every C1 byte as 1 byte (identical output).
        if has_cs and not ((mode1_bare_only or mode2_bare_only) and not fl.has_esc):
            if _run_esc2_family(_CS_STRIP_NONE, _CS_KIND_NONE, True):
                return views, True

        # Mode 5: Bare-ESC-only for control-string introducers (strips ONLY \x1b).
        # Skip if ESC-only (no C1) and Mode 1/2 already stripped every \x1b as 1 byte.
        if (
            fl.has_esc
            and (has_cs or fl.has_2byte_ident)
            and not ((mode1_bare_only or mode2_bare_only) and esc_fast_ansi_only)
        ):
            if _run_esc2_family(_CS_STRIP_NONE, _CS_KIND_NONE, False):
                return views, True

        # Mode 6: Preserve trailing ident final bytes on non-digit-preceded CSI (\x1b[s, \x1b[=s,
        # \x1b[ s, \x1b[31 s, \x9b s) and nF ESC (\x1b s) so CSI + escape-encoded combos decode cleanly.
        if fl.has_preservable_csi or fl.has_nf_esc:
            exc_p1, _ = _strip_and_add(
                True,
                _CS_STRIP_ALL,
                _CS_KIND_NONE,
                False,
                _ESC2_ALL,
                esc_only_fast=esc_fast_all_ctrl,
                preserve_mode=_PRESERVE_ALL_IDENT,
            )
            if exc_p1:
                return views, True
            if fl.has_2byte_ident:
                exc_p2, _ = _strip_and_add(
                    True,
                    _CS_STRIP_ALL,
                    _CS_KIND_NONE,
                    False,
                    _ESC2_NON_IDENT,
                    esc_only_fast=esc_fast_all_ctrl,
                    preserve_mode=_PRESERVE_ALL_IDENT,
                )
                if exc_p2:
                    return views, True
            if fl.has_vt100_digit:
                exc_p3, _ = _strip_and_add(
                    True,
                    _CS_STRIP_ALL,
                    _CS_KIND_NONE,
                    False,
                    _ESC2_VT100,
                    esc_only_fast=esc_fast_all_ctrl,
                    preserve_mode=_PRESERVE_ALL_IDENT,
                )
                if exc_p3:
                    return views, True
            if fl.has_other_2byte_digit:
                exc_p4, _ = _strip_and_add(
                    True,
                    _CS_STRIP_ALL,
                    _CS_KIND_NONE,
                    False,
                    _ESC2_NON_ALPHA,
                    esc_only_fast=esc_fast_all_ctrl,
                    preserve_mode=_PRESERVE_ALL_IDENT,
                )
                if exc_p4:
                    return views, True
            if has_cs:
                exc_p5, _ = _strip_and_add(
                    True,
                    _CS_STRIP_NONE,
                    _CS_KIND_NONE,
                    True,
                    _ESC2_ALL,
                    esc_only_fast=esc_fast_all_ctrl,
                    preserve_mode=_PRESERVE_ALL_IDENT,
                )
                if exc_p5:
                    return views, True
                if fl.has_2byte_ident:
                    exc_p6, _ = _strip_and_add(
                        True,
                        _CS_STRIP_NONE,
                        _CS_KIND_NONE,
                        True,
                        _ESC2_VT100,
                        esc_only_fast=esc_fast_all_ctrl,
                        preserve_mode=_PRESERVE_ALL_IDENT,
                    )
                    if exc_p6:
                        return views, True

        # Mode 7 ([R5-HIGH-1]): Prefiltered non-SGR CSI / nF ESC introducer-unwrap view
        # (strips ONLY \x1b[, \u009b, and bare \x1b before nF intermediates while keeping standard
        # SGR color/reset sequences stripped so benign colored text has zero false positives).
        if fl.has_non_sgr_csi or fl.has_nf_esc:
            exc_u1, _ = _strip_and_add(
                True,
                _CS_STRIP_ALL,
                _CS_KIND_NONE,
                False,
                _ESC2_ALL,
                esc_only_fast=esc_fast_all_ctrl,
                preserve_mode=_PRESERVE_UNWRAP_NON_SGR,
            )
            if exc_u1:
                return views, True
            if has_cs:
                exc_u2, _ = _strip_and_add(
                    True,
                    _CS_STRIP_NONE,
                    _CS_KIND_NONE,
                    True,
                    _ESC2_ALL,
                    esc_only_fast=esc_fast_all_ctrl,
                    preserve_mode=_PRESERVE_UNWRAP_NON_SGR,
                )
                if exc_u2:
                    return views, True

    return views, False


def decode_escaped_variants(text: str) -> tuple[str, ...]:
    """Return bounded multi-pass escape-decoded text variants (raw + up to 6 passes)."""
    if not isinstance(text, str) or not text:
        return ()
    views, _ = _build_mapped_views(text, include_control_views=False)
    return tuple(v.text for v in views)


# ---------------------------------------------------------------------------
# O(N) Aho-Corasick explicit secret matcher
# ---------------------------------------------------------------------------


class _AhoCorasickMatcher:
    """Linear-time multi-pattern matcher with C-speed fastsearch for small pattern sets."""

    __slots__ = (
        "_next",
        "_fail",
        "_max_len",
        "_fast_patterns",
        "_patterns",
        "max_pattern_length",
        "_opt_trie_next",
        "_opt_trie_end",
    )

    def __init__(self, patterns: Sequence[str]) -> None:
        clean = tuple(p for p in patterns if p)
        self._patterns: tuple[str, ...] = clean
        self.max_pattern_length: int = max((len(p) for p in clean), default=0)
        self._opt_trie_next: list[dict[str, int]] | None = None
        self._opt_trie_end: list[bool] | None = None
        self._fast_patterns: tuple[str, ...] | None = clean if len(clean) <= 64 else None
        self._next: list[dict[str, int]] = [{}]
        self._fail: list[int] = [0]
        self._max_len: list[int] = [0]

        if self._fast_patterns is not None:
            return

        for pattern in clean:
            state = 0
            for ch in pattern:
                nxt = self._next[state].get(ch)
                if nxt is None:
                    nxt = len(self._next)
                    self._next[state][ch] = nxt
                    self._next.append({})
                    self._fail.append(0)
                    self._max_len.append(0)
                state = nxt
            if len(pattern) > self._max_len[state]:
                self._max_len[state] = len(pattern)

        queue: deque[int] = deque()
        for child in self._next[0].values():
            self._fail[child] = 0
            queue.append(child)

        while queue:
            current = queue.popleft()
            cur_fail = self._fail[current]
            for ch, child in self._next[current].items():
                f = cur_fail
                while f != 0 and ch not in self._next[f]:
                    f = self._fail[f]
                fail_target = self._next[f].get(ch, 0)
                self._fail[child] = fail_target
                if self._max_len[fail_target] > self._max_len[child]:
                    self._max_len[child] = self._max_len[fail_target]
                queue.append(child)

    def get_optional_csi_trie(self) -> tuple[list[dict[str, int]], list[bool]]:
        """Lazily build direct full-pattern goto trie (no failure links) for optional-CSI scanning."""
        if self._opt_trie_next is None or self._opt_trie_end is None:
            t_next: list[dict[str, int]] = [{}]
            t_end: list[bool] = [False]
            for pattern in self._patterns:
                st = 0
                for ch in pattern:
                    nxt = t_next[st].get(ch)
                    if nxt is None:
                        nxt = len(t_next)
                        t_next[st][ch] = nxt
                        t_next.append({})
                        t_end.append(False)
                    st = nxt
                t_end[st] = True
            self._opt_trie_next = t_next
            self._opt_trie_end = t_end
        return self._opt_trie_next, self._opt_trie_end

    def has_match(self, s: str) -> bool:
        if not s:
            return False
        if self._fast_patterns is not None:
            for pattern in self._fast_patterns:
                if pattern in s:
                    return True
            return False
        if len(self._next) <= 1:
            return False
        next_table = self._next
        fail_table = self._fail
        max_len_table = self._max_len
        state = 0
        for ch in s:
            while state != 0 and ch not in next_table[state]:
                state = fail_table[state]
            state = next_table[state].get(ch, 0)
            if max_len_table[state] > 0:
                return True
        return False

    def collect_spans(self, view: _MappedView, out_spans: list[tuple[int, int]]) -> None:
        s = view.text
        if not s:
            return
        os_ = view.orig_starts
        oe_ = view.orig_ends
        if self._fast_patterns is not None:
            for pattern in self._fast_patterns:
                plen = len(pattern)
                pos = s.find(pattern, 0)
                while pos != -1:
                    out_spans.append((os_[pos], oe_[pos + plen - 1]))
                    pos = s.find(pattern, pos + 1)
            return
        if len(self._next) <= 1:
            return
        next_table = self._next
        fail_table = self._fail
        max_len_table = self._max_len
        state = 0
        for i, ch in enumerate(s):
            while state != 0 and ch not in next_table[state]:
                state = fail_table[state]
            state = next_table[state].get(ch, 0)
            match_len = max_len_table[state]
            if match_len > 0:
                start_idx = i - match_len + 1
                out_spans.append((os_[start_idx], oe_[i]))


def _strip_splice_controls_only(text: str) -> str:
    return "".join(
        ch
        for ch in text
        if not (
            0xD800 <= ord(ch) <= 0xDFFF
            or ord(ch) == 0x7F
            or (0x80 <= ord(ch) <= 0x9F)
            or (ord(ch) <= 0x1F and ch not in ("\n", "\r", "\t"))
        )
    )


def _expand_explicit_secrets(secrets: Sequence[str]) -> list[str]:
    variants: set[str] = set()

    def _add(candidate: str | None) -> None:
        if not candidate or len(candidate) < MIN_EXPLICIT_SECRET_LENGTH:
            return
        if not candidate.strip():
            return
        if candidate.upper() in _REDACTED_UPPER:
            return
        variants.add(candidate)

    def _expand_one(base: str) -> None:
        if len(base) < MIN_EXPLICIT_SECRET_LENGTH or not base.strip() or base.upper() in _REDACTED_UPPER:
            return
        _add(base)
        if not contains_lone_surrogate(base):
            try:
                json_utf8 = json.dumps(base, ensure_ascii=False)[1:-1]
                _add(json_utf8)
                if "/" in json_utf8:
                    _add(json_utf8.replace("/", "\\/"))
            except (TypeError, ValueError):
                pass
            try:
                json_ascii = json.dumps(base, ensure_ascii=True)[1:-1]
                _add(json_ascii)
            except (TypeError, ValueError):
                pass
        if "/" in base:
            _add(base.replace("/", "\\/"))
        if not contains_lone_surrogate(base):
            try:
                pct = quote(base, safe="")
                _add(pct)
                _add(pct.lower())
                _add(quote(pct, safe=""))
            except UnicodeEncodeError:
                pass

    def _expand_with_trim(candidate: str) -> None:
        _expand_one(candidate)
        trimmed = candidate.strip()
        if trimmed != candidate:
            _expand_one(trimmed)

    for item in secrets:
        if not isinstance(item, str) or not item:
            continue
        _expand_with_trim(item)
        if "\r" in item or "\n" in item:
            lf = item.replace("\r\n", "\n").replace("\r", "\n")
            if lf != item:
                _expand_with_trim(lf)
            crlf = lf.replace("\n", "\r\n")
            if crlf != item and crlf != lf:
                _expand_with_trim(crlf)
            cr = lf.replace("\n", "\r")
            if cr != item and cr != lf:
                _expand_with_trim(cr)
            _expand_with_trim(lf.replace("\n", " "))
            _expand_with_trim(lf.replace("\n", "  "))
            scrubbed_lf = scrub_control_chars(lf)
            if scrubbed_lf != lf:
                _expand_with_trim(scrubbed_lf)
        if contains_control_char(item) or contains_lone_surrogate(item):
            scrubbed = scrub_control_chars(item)
            if scrubbed and scrubbed != item:
                _expand_with_trim(scrubbed)
            ctrl_only = _strip_splice_controls_only(item)
            if ctrl_only and ctrl_only != item:
                _expand_with_trim(ctrl_only)

    return list(variants)


# ---------------------------------------------------------------------------
# Scoped quote-nesting stack, contractions, RFC 9110 challenge guard & scanners
# ---------------------------------------------------------------------------


def _is_credential_body_char(ch: str) -> bool:
    code = ord(ch)
    if code <= 0x20 or code >= 0x7F:
        return False
    return ch not in _CREDENTIAL_DELIMITERS


def _is_basic_token_char(code: int) -> bool:
    return _is_ascii_alnum(code) or code in (0x2B, 0x2F, 0x3D, 0x3A, 0x2D, 0x5F)


def _is_redacted_placeholder_token(token: str) -> bool:
    return token == REDACTED or token == f"{REDACTED}."


def _is_auth_prose_word(token: str) -> bool:
    if not token or not token.isascii() or not token.isalpha():
        return False
    if token.islower() or token.istitle() or token.isupper():
        return token.lower() in _AUTH_PROSE_STOPWORDS
    return False


def _looks_like_bearer_token(token: str) -> bool:
    if len(token) < 4 or _is_redacted_placeholder_token(token) or _is_auth_prose_word(token):
        return False
    if len(token) >= 6:
        return True
    return any(not _is_ascii_lower(ord(ch)) for ch in token)


def _looks_like_basic_token(token: str) -> bool:
    if len(token) < 4 or _is_redacted_placeholder_token(token) or _is_auth_prose_word(token):
        return False
    has_upper = False
    has_lower = False
    has_special = False
    for ch in token:
        code = ord(ch)
        if _is_ascii_upper(code):
            has_upper = True
        elif _is_ascii_lower(code):
            has_lower = True
        elif _is_ascii_digit(code) or code in (0x2B, 0x2F, 0x3D, 0x3A, 0x2D, 0x5F):
            has_special = True
        else:
            return False
    if len(token) >= 8:
        return True
    return (has_upper and has_lower) or has_special


def _is_strict_unquoted_challenge_value(s: str, start: int, end: int) -> bool:
    """Strict RFC 9110 §5.6.2 unquoted challenge value: tchar-only, <=64 chars, no :/=+ or JWT >=2 dots."""
    val_len = end - start
    if val_len <= 0 or val_len > _MAX_UNQUOTED_CHALLENGE_VALUE_LEN:
        return False
    dots = 0
    for k in range(start, end):
        ch = s[k]
        if ch == ".":
            dots += 1
            if dots >= 2:
                return False
            continue
        if _is_ascii_alnum(ord(ch)) or ch in _RFC9110_UNQUOTED_EXTRA:
            continue
        return False
    return True


def _match_auth_scheme_at(s: str, offset: int) -> tuple[str, int] | None:
    if offset + 5 > len(s):
        return None
    c0 = s[offset]
    c1 = s[offset + 1]
    if c0 in ("b", "B"):
        if c1 in ("e", "E") and _starts_with_ascii_ci(s, offset, "bearer"):
            return ("bearer", 6)
        if c1 in ("a", "A") and _starts_with_ascii_ci(s, offset, "basic"):
            return ("basic", 5)
        return None
    if c0 in ("t", "T"):
        if c1 in ("o", "O") and _starts_with_ascii_ci(s, offset, "token"):
            return ("token", 5)
        return None
    if c0 in ("h", "H"):
        if c1 in ("m", "M") and _starts_with_ascii_ci(s, offset, "hmac-sha256"):
            return ("hmac", 11)
        return None
    return None


def _is_adjacent_auth_scheme(s: str, pos: int) -> bool:
    matched = _match_auth_scheme_at(s, pos)
    if matched is None:
        return False
    after = pos + matched[1]
    if after >= len(s):
        return True
    ch = s[after]
    return ch in _AUTH_SEPARATORS or ch == ":" or not _is_credential_body_char(ch)


def _is_english_contraction_at(s: str, idx: int) -> bool:
    n = len(s)
    if idx <= 0 or idx + 1 >= n or s[idx] != "'" or not _is_ascii_alpha(ord(s[idx - 1])):
        return False

    word_start = idx - 1
    while word_start > 0 and _is_ascii_alpha(ord(s[word_start - 1])):
        word_start -= 1
    word_len = idx - word_start

    if word_len == 1 and s[word_start] in ("o", "O"):
        if word_start == 0 or not _is_ascii_alnum(ord(s[word_start - 1])):
            if idx + 5 < n and (idx + 6 >= n or not _is_ascii_alnum(ord(s[idx + 6]))):
                tail = s[idx + 1 : idx + 6]
                if tail == "clock" or (s[word_start] == "O" and tail == "CLOCK"):
                    return True
        return False

    if word_len == 1 and s[word_start] in ("I", "i"):
        if word_start == 0 or not _is_ascii_alnum(ord(s[word_start - 1])):
            upper_prefix = s[word_start] == "I"
            c1 = s[idx + 1]
            if idx + 2 >= n or not _is_ascii_alnum(ord(s[idx + 2])):
                if c1 in ("m", "d") or (upper_prefix and c1 in ("M", "D")):
                    return True
            if idx + 2 < n and (idx + 3 >= n or not _is_ascii_alnum(ord(s[idx + 3]))):
                pair = s[idx + 1 : idx + 3]
                if pair in ("ve", "ll") or (upper_prefix and pair in ("VE", "LL")):
                    return True
        return False

    if word_len < 2:
        return False
    prev_all_upper = all(_is_ascii_upper(ord(s[k])) for k in range(word_start, idx))
    c1 = s[idx + 1]
    if idx + 2 >= n or not _is_ascii_alnum(ord(s[idx + 2])):
        if c1 in ("s", "t", "m", "d"):
            return True
        if c1 in ("S", "T", "M", "D"):
            return prev_all_upper
        return False
    if idx + 2 < n and (idx + 3 >= n or not _is_ascii_alnum(ord(s[idx + 3]))):
        pair = s[idx + 1 : idx + 3]
        if pair in ("re", "ve", "ll"):
            return True
        if prev_all_upper and pair in ("RE", "VE", "LL"):
            return True
    return False


def _is_english_plural_possessive_at(s: str, idx: int) -> bool:
    return (
        idx >= 2
        and s[idx] == "'"
        and s[idx - 1] in ("s", "S")
        and _is_ascii_alpha(ord(s[idx - 2]))
        and (idx + 1 >= len(s) or not _is_ascii_alnum(ord(s[idx + 1])))
    )


def _escaped_backslash_level(odd_k: int) -> int:
    x = odd_k + 1
    zeros = 0
    while x > 0 and (x & 1) == 0:
        x >>= 1
        zeros += 1
    return zeros


class _QuoteTracker:
    """Scoped O(N) quote-nesting stack tracking raw, decoded, and escaped quotes."""

    __slots__ = ("_text", "_orig_starts", "_orig_ends", "_bs_level", "_pos", "_stack")

    def __init__(self, view: _MappedView) -> None:
        self._text = view.text
        self._orig_starts = view.orig_starts
        self._orig_ends = view.orig_ends
        self._bs_level = view.bs_level
        self._pos = 0
        self._stack: list[tuple[str, int, int]] = []

    def is_open(self, quote_ch: str, kind: int, level: int) -> bool:
        for fq, fkind, flvl in self._stack:
            if fq == quote_ch and fkind == kind and flvl == level:
                return True
        return False

    def _toggle(self, quote_ch: str, kind: int, level: int) -> None:
        for i in range(len(self._stack) - 1, -1, -1):
            fq, fkind, flvl = self._stack[i]
            if fq == quote_ch and fkind == kind and flvl == level:
                del self._stack[i:]
                return
        self._stack.append((quote_ch, kind, level))

    def advance_to(self, target: int) -> None:
        s = self._text
        os_ = self._orig_starts
        oe_ = self._orig_ends
        lvl = self._bs_level
        n = len(s)
        limit = target if target < n else n
        skip_search = _QUOTE_TRACKER_SKIP_RE.search

        while self._pos < limit:
            m = skip_search(s, self._pos, limit)
            if m is None:
                self._pos = limit
                break
            self._pos = m.start()
            c = s[self._pos]
            if c in ("\n", "\r"):
                if oe_[self._pos] - os_[self._pos] == 1:
                    self._stack.clear()
                self._pos += 1
                continue
            if c == "\\":
                bs_start = self._pos
                while self._pos < n and s[self._pos] == "\\":
                    self._pos += 1
                k = self._pos - bs_start
                if (k & 1) == 1 and self._pos < n:
                    escaped_ch = s[self._pos]
                    if escaped_ch in ('"', "'"):
                        esc_lvl = _escaped_backslash_level(k)
                        if escaped_ch == "'" and _is_english_contraction_at(s, self._pos):
                            self._pos += 1
                            continue
                        if (
                            escaped_ch == "'"
                            and not self.is_open("'", _QUOTE_ESCAPED, esc_lvl)
                            and _is_english_plural_possessive_at(s, self._pos)
                        ):
                            self._pos += 1
                            continue
                        self._toggle(escaped_ch, _QUOTE_ESCAPED, esc_lvl)
                    self._pos += 1
                continue
            if c in ('"', "'"):
                dl = lvl[self._pos]
                kind = _QUOTE_DECODED if dl > 0 else _QUOTE_RAW
                if c == "'" and _is_english_contraction_at(s, self._pos):
                    self._pos += 1
                    continue
                if (
                    c == "'"
                    and not self.is_open("'", kind, dl)
                    and _is_english_plural_possessive_at(s, self._pos)
                ):
                    self._pos += 1
                    continue
                self._toggle(c, kind, dl)
            self._pos += 1


def _is_rfc9110_challenge_param_at(
    view: _MappedView,
    raw_qt: _QuoteTracker,
    view_qt: _QuoteTracker,
    tok_start: int,
    core_end: int,
) -> bool:
    s = view.text
    lvl = view.bs_level
    n = len(s)

    limit = min(core_end, tok_start + _MAX_CHALLENGE_PARAM_LEN + 1)
    eq_idx = s.find("=", tok_start, limit)
    if eq_idx <= tok_start:
        return False
    if eq_idx + 1 < n and s[eq_idx + 1] == "=":
        return False
    if s[tok_start:eq_idx].lower() not in CHALLENGE_PARAM_NAMES:
        return False

    if eq_idx + 1 < core_end:
        return _is_strict_unquoted_challenge_value(s, eq_idx + 1, core_end)

    if core_end >= n:
        return False

    q = ""
    esc_lvl = 0
    dec_lvl = 0
    val_start = -1
    ch = s[core_end]

    if ch == "\\":
        bs_end = core_end
        while bs_end < n and s[bs_end] == "\\":
            bs_end += 1
        k = bs_end - core_end
        if (k & 1) == 1 and bs_end < n and s[bs_end] in ('"', "'"):
            q = s[bs_end]
            esc_lvl = _escaped_backslash_level(k)
            val_start = bs_end + 1
        else:
            return False
    elif ch in ('"', "'"):
        q = ch
        dl = lvl[core_end]
        if dl > 0:
            dec_lvl = dl
            val_start = core_end + 1
        else:
            if raw_qt.is_open(q, _QUOTE_RAW, 0) or view_qt.is_open(q, _QUOTE_RAW, 0):
                return False
            val_start = core_end + 1
    else:
        return False

    if esc_lvl > 0 and view_qt.is_open(q, _QUOTE_ESCAPED, esc_lvl):
        return False
    if dec_lvl > 0 and view_qt.is_open(q, _QUOTE_DECODED, dec_lvl):
        return False

    if val_start >= n or s[val_start] in _CHALLENGE_VALUE_BAD_START:
        return False

    scan_limit = min(n, val_start + _MAX_CHALLENGE_VALUE_LEN)
    found_close = -1
    after_close = -1
    p = val_start

    while p < scan_limit:
        c = s[p]
        code = ord(c)
        if code <= 0x1F or code >= 0x7F or c in ("{", "}", "[", "]"):
            return False
        if esc_lvl > 0:
            if c == q:
                return False
            if c == "\\":
                bs_end = p
                while bs_end < n and s[bs_end] == "\\":
                    bs_end += 1
                k = bs_end - p
                if bs_end < n and s[bs_end] == q:
                    if (k & 1) == 0:
                        return False
                    c_lvl = _escaped_backslash_level(k)
                    if c_lvl == esc_lvl:
                        found_close = p
                        after_close = bs_end + 1
                        break
                    if c_lvl < esc_lvl:
                        return False
                    p = bs_end + 1
                    continue
                p = bs_end + (1 if ((k & 1) == 1 and bs_end < n) else 0)
                continue
        elif dec_lvl > 0:
            if c == q:
                cur_lvl = lvl[p]
                if cur_lvl == dec_lvl:
                    found_close = p
                    after_close = p + 1
                    break
                if cur_lvl < dec_lvl:
                    return False
        else:
            if c == "\\":
                if p + 1 < n:
                    p += 2
                    continue
                return False
            if c == q and lvl[p] == 0:
                found_close = p
                after_close = p + 1
                break
        p += 1

    if found_close <= val_start:
        return False
    # Allow standard SGR color/reset CSIs (\x1b[0m, \x1b[39m, \x1b[m) immediately after closing quote.
    while after_close < n and s[after_close] in ("\x1b", "\x9b"):
        sgr_start = after_close + 2 if (s[after_close] == "\x1b" and after_close + 1 < n and s[after_close + 1] == "[") else (
            after_close + 1 if s[after_close] == "\x9b" else -1
        )
        if sgr_start < 0:
            break
        sj = sgr_start
        while sj < n and 0x30 <= ord(s[sj]) <= 0x3F:
            sj += 1
        while sj < n and 0x20 <= ord(s[sj]) <= 0x2F:
            sj += 1
        if sj < n and 0x40 <= ord(s[sj]) <= 0x7E and _is_standard_sgr_csi(s, sgr_start, sj):
            after_close = sj + 1
            continue
        break
    if after_close < n and s[after_close] not in _CHALLENGE_AFTER_CLOSE_OK:
        if not ((esc_lvl > 0 or dec_lvl > 0) and s[after_close] == "\\"):
            return False
    return True


def _collect_auth_scheme_spans(
    raw_view: _MappedView,
    view: _MappedView,
    out_spans: list[tuple[int, int]],
) -> None:
    s = view.text
    if len(s) < 7 or not _has_auth_lead(s):
        return

    os_ = view.orig_starts
    oe_ = view.orig_ends
    lvl = view.bs_level
    n = len(s)

    raw_qt: _QuoteTracker | None = None
    view_qt: _QuoteTracker | None = None
    raw_idx = 0
    raw_len = len(raw_view.text)

    def _advance_quotes(view_idx: int) -> tuple[_QuoteTracker, _QuoteTracker]:
        nonlocal raw_qt, view_qt, raw_idx
        if raw_qt is None:
            raw_qt = _QuoteTracker(raw_view)
        if view_qt is None:
            view_qt = _QuoteTracker(view)
        orig_pos = os_[view_idx]
        raw_os = raw_view.orig_starts
        while raw_idx < raw_len and raw_os[raw_idx] < orig_pos:
            raw_idx += 1
        raw_qt.advance_to(raw_idx)
        view_qt.advance_to(view_idx)
        return raw_qt, view_qt

    cached_run_start = -1
    cached_run_end = -1
    cached_core_end = -1
    cached_basic_last_bad = -2
    cached_basic_checked_from = -1

    search = _AUTH_LEAD_RE.search
    i = 0
    while i < n:
        m = search(s, i)
        if m is None:
            break
        i = m.start()
        if i > 0 and os_[i] == oe_[i - 1] and (_is_ascii_alnum(ord(s[i - 1])) or s[i - 1] == "_"):
            i += 1
            continue

        matched = _match_auth_scheme_at(s, i)
        if matched is None:
            i += 1
            continue
        scheme, scheme_len = matched

        ws_start = i + scheme_len
        ws_end = ws_start
        while ws_end < n and (s[ws_end] in _AUTH_SEPARATORS or s[ws_end] == ":"):
            ws_end += 1
        if ws_end == ws_start or ws_end >= n:
            i = max(ws_end, i + 1)
            continue

        quote_ch = ""
        quote_lvl = 0
        quoted = False
        if s[ws_end] in ('"', "'"):
            q_ch = s[ws_end]
            q_lvl = lvl[ws_end]
            if q_lvl == 0:
                quoted = True
                quote_ch = q_ch
                quote_lvl = 0
            else:
                _, vqt = _advance_quotes(ws_end)
                if not vqt.is_open(q_ch, _QUOTE_DECODED, q_lvl):
                    quoted = True
                    quote_ch = q_ch
                    quote_lvl = q_lvl
        inner_start = ws_end + 1 if quoted else ws_end
        if inner_start >= n:
            i = max(ws_end, i + 1)
            continue

        if _is_adjacent_auth_scheme(s, inner_start):
            i = inner_start
            continue

        if not quoted and cached_run_start <= inner_start < cached_run_end:
            tok_end = cached_run_end
            core_end = cached_core_end
        else:
            tok_end = inner_start
            while tok_end < n:
                if (
                    quoted
                    and s[tok_end] == quote_ch
                    and (quote_lvl == 0 or lvl[tok_end] == quote_lvl or lvl[tok_end] == 0)
                ):
                    break
                if s.startswith(REDACTED, tok_end):
                    tok_end += len(REDACTED)
                elif _is_credential_body_char(s[tok_end]):
                    tok_end += 1
                elif s[tok_end] == "\\" and tok_end + 1 < n and s[tok_end + 1] == "/":
                    tok_end += 2
                else:
                    break
            core_end = tok_end
            if tok_end == n or not _is_credential_body_char(s[tok_end]):
                while core_end > inner_start and s[core_end - 1] == ".":
                    core_end -= 1
            if not quoted:
                cached_run_start = inner_start
                cached_run_end = tok_end
                cached_core_end = core_end
                cached_basic_last_bad = -2
                cached_basic_checked_from = core_end

        if core_end > inner_start:
            if not quoted and scheme in ("basic", "bearer"):
                eq_lim = min(core_end, inner_start + _MAX_CHALLENGE_PARAM_LEN + 1)
                if s.find("=", inner_start, eq_lim) > inner_start:
                    rqt, vqt = _advance_quotes(i)
                    if _is_rfc9110_challenge_param_at(view, rqt, vqt, inner_start, core_end):
                        i = max(ws_end, i + 1)
                        continue

            redact_end = core_end
            if scheme == "basic":
                if not quoted:
                    if cached_basic_last_bad == -2:
                        found_bad = -1
                        for idx in range(core_end - 1, inner_start - 1, -1):
                            if not _is_basic_token_char(ord(s[idx])):
                                found_bad = idx
                                break
                        cached_basic_last_bad = found_bad
                        cached_basic_checked_from = inner_start if found_bad == -1 else found_bad
                    elif cached_basic_last_bad == -1 and inner_start < cached_basic_checked_from:
                        for idx in range(cached_basic_checked_from - 1, inner_start - 1, -1):
                            if not _is_basic_token_char(ord(s[idx])):
                                cached_basic_last_bad = idx
                                break
                        cached_basic_checked_from = inner_start
                    if cached_basic_last_bad >= inner_start:
                        basic_end = inner_start
                        while basic_end < core_end and _is_basic_token_char(ord(s[basic_end])):
                            basic_end += 1
                        boundary_ok = False
                        if basic_end > inner_start and basic_end < core_end:
                            stop_ch = s[basic_end]
                            if stop_ch == "%":
                                if _is_valid_percent_at(s, basic_end):
                                    pct_byte = (_hex_value(s[basic_end + 1]) << 4) | _hex_value(
                                        s[basic_end + 2]
                                    )
                                    boundary_ok = not _is_basic_token_char(pct_byte)
                            elif not _is_ascii_alnum(ord(stop_ch)):
                                boundary_ok = True
                        if not boundary_ok:
                            i = max(ws_end, i + 1)
                            continue
                        redact_end = basic_end
                should_redact = _looks_like_basic_token(s[inner_start:redact_end])
            elif scheme == "hmac":
                token = s[inner_start:core_end]
                should_redact = (
                    not _is_redacted_placeholder_token(token)
                    and not _is_auth_prose_word(token)
                    and (":" in token or len(token) >= 6)
                )
            else:
                token = s[inner_start:core_end]
                should_redact = _looks_like_bearer_token(token)

            if should_redact:
                out_spans.append((os_[inner_start], oe_[redact_end - 1]))
                if (
                    quoted
                    and tok_end < n
                    and s[tok_end] == quote_ch
                    and (quote_lvl == 0 or lvl[tok_end] == quote_lvl or lvl[tok_end] == 0)
                ):
                    i = tok_end + 1
                elif redact_end < core_end:
                    i = redact_end
                else:
                    i = tok_end
                continue

        i = inner_start if quoted else max(ws_end, i + 1)


def _collect_v1_hex_spans(view: _MappedView, out_spans: list[tuple[int, int]]) -> None:
    s = view.text
    n = len(s)
    if n < 19 or not _has_v1_lead(s):
        return
    os_ = view.orig_starts
    oe_ = view.orig_ends
    search = _V1_LEAD_RE.search
    i = 0

    while i <= n - 3:
        m = search(s, i)
        if m is None:
            break
        i = m.start()
        if i > 0 and os_[i] == oe_[i - 1] and _is_ascii_alnum(ord(s[i - 1])):
            i += 1
            continue
        p = i + 2
        if i > 0 and s[i - 1] in ('"', "'") and p < n and s[p] == s[i - 1]:
            p += 1
        while p < n and s[p] in _V1_WHITESPACE:
            p += 1
        if p >= n or s[p] not in ("=", ":"):
            i += 2
            continue
        p += 1
        while p < n and s[p] in _V1_WHITESPACE:
            p += 1
        quoted = p < n and s[p] in ('"', "'")
        quote_ch = s[p] if quoted else ""
        if quoted:
            p += 1
        hex_start = p
        while p < n and _is_hex_code(ord(s[p])):
            p += 1
        hex_len = p - hex_start
        right_ok = p == n or (quoted and s[p] == quote_ch) or not _is_ascii_alnum(ord(s[p]))
        if hex_len >= 64 or (hex_len >= 16 and right_ok):
            out_spans.append((os_[hex_start], oe_[p - 1]))
            i = p + 1 if (quoted and p < n and s[p] == quote_ch) else p
        else:
            i = hex_start if quoted else max(p, i + 2)


def _collect_credential_prefix_spans(view: _MappedView, out_spans: list[tuple[int, int]]) -> None:
    s = view.text
    n = len(s)
    if n < 5 or "_" not in s:
        return
    low = s.lower()
    use_fast_find = len(low) == n
    if use_fast_find:
        next_hits = [low.find(p, 0) for p in CREDENTIAL_PREFIXES]
        if not any(h != -1 for h in next_hits):
            return
    elif not _has_cred_lead(s):
        return
    os_ = view.orig_starts
    oe_ = view.orig_ends
    search = _CRED_LEAD_RE.search
    i = 0

    while i < n:
        if use_fast_find:
            best_pos = -1
            best_end = -1
            for pi, prefix in enumerate(CREDENTIAL_PREFIXES):
                hit = next_hits[pi]
                if hit != -1 and hit < i:
                    hit = low.find(prefix, i)
                    next_hits[pi] = hit
                if hit != -1 and (best_pos == -1 or hit < best_pos):
                    best_pos = hit
                    best_end = hit + len(prefix)
            if best_pos == -1:
                break
            if not s[best_pos:best_end].isascii():
                i = best_pos + 1
                continue
            i = best_pos
            body_start = best_end
        else:
            m = search(s, i)
            if m is None:
                break
            i = m.start()
            body_start = m.end()
        if i > 0 and os_[i] == oe_[i - 1] and _is_ascii_alnum(ord(s[i - 1])):
            i += 1
            continue

        body_end = body_start
        while body_end < n:
            ch = s[body_end]
            if ch == "%":
                if _is_valid_percent_at(s, body_end):
                    dec_byte = (_hex_value(s[body_end + 1]) << 4) | _hex_value(s[body_end + 2])
                    if (
                        dec_byte <= 0x20
                        or dec_byte == 0x7F
                        or (dec_byte < 0x80 and chr(dec_byte) in _CREDENTIAL_DELIMITERS)
                    ):
                        break
                    body_end += 3
                    continue
                body_end += 1
            elif _is_credential_body_char(ch):
                body_end += 1
            elif ch == "\\" and body_end + 1 < n and s[body_end + 1] == "/":
                body_end += 2
            else:
                break

        core_end = body_end
        if body_end > body_start and (body_end == n or not _is_credential_body_char(s[body_end])):
            trimmed = core_end
            while trimmed > body_start and s[trimmed - 1] == ".":
                trimmed -= 1
            if trimmed > body_start:
                core_end = trimmed

        if core_end > body_start:
            stars_start = core_end
            while stars_start > body_start and s[stars_start - 1] == "*":
                stars_start -= 1
            if stars_start == body_start:
                i = max(body_end, body_start)
                continue
            out_spans.append((os_[i], oe_[core_end - 1]))
        i = max(body_end, body_start)


def _merge_spans(spans: list[tuple[int, int]], text_len: int) -> list[tuple[int, int]]:
    valid = [(s, e) for s, e in spans if 0 <= s < e <= text_len]
    if len(valid) <= 1:
        return valid
    valid.sort()
    merged: list[tuple[int, int]] = [valid[0]]
    for start, end in valid[1:]:
        last_start, last_end = merged[-1]
        if start <= last_end:
            if end > last_end:
                merged[-1] = (last_start, end)
        else:
            merged.append((start, end))
    return merged


def _apply_spans(text: str, spans: list[tuple[int, int]]) -> str:
    merged = _merge_spans(spans, len(text))
    if not merged:
        return text
    parts: list[str] = []
    cursor = 0
    for start, end in merged:
        if start > cursor:
            parts.append(text[cursor:start])
        parts.append(REDACTED)
        cursor = end
    if cursor < len(text):
        parts.append(text[cursor:])
    return "".join(parts)


# ---------------------------------------------------------------------------
# Single-pass O(N) Optional-CSI/nF Shift-Or + Explicit Trie Scanner
# (Handles arbitrary multi-CSI/nF prefix & body splits, decoy \x1b[m/\x1b[K,
#  digit-param CSIs like \x1b[1sk_test_..., and non-ident CSI final bytes.)
# ---------------------------------------------------------------------------

_SO_KIND_CRED = 0
_SO_KIND_BEARER = 1
_SO_KIND_BASIC = 2
_SO_KIND_TOKEN = 3
_SO_KIND_HMAC = 4
_SO_KIND_V1 = 5

_SHIFTOR_PATTERNS: tuple[tuple[str, int], ...] = (
    ("sk_live_", _SO_KIND_CRED),
    ("sk_test_", _SO_KIND_CRED),
    ("pk_live_", _SO_KIND_CRED),
    ("pk_test_", _SO_KIND_CRED),
    ("rk_live_", _SO_KIND_CRED),
    ("rk_test_", _SO_KIND_CRED),
    ("rs_live_", _SO_KIND_CRED),
    ("rs_test_", _SO_KIND_CRED),
    ("whsec_", _SO_KIND_CRED),
    ("wgt_", _SO_KIND_CRED),
    ("bearer", _SO_KIND_BEARER),
    ("basic", _SO_KIND_BASIC),
    ("token", _SO_KIND_TOKEN),
    ("hmac-sha256", _SO_KIND_HMAC),
    ("v1", _SO_KIND_V1),
)


def _build_shiftor_tables() -> tuple[list[int], int, int, int, int, int, dict[int, int]]:
    char_masks = [0] * 128
    start_mask = 0
    start_cred_v1_mask = 0
    start_auth_mask = 0
    cont_mask = 0
    accept_mask = 0
    accept_kind: dict[int, int] = {}
    bit = 0
    for pat, kind in _SHIFTOR_PATTERNS:
        plen = len(pat)
        s_bit = 1 << bit
        start_mask |= s_bit
        if kind in (_SO_KIND_CRED, _SO_KIND_V1):
            start_cred_v1_mask |= s_bit
        else:
            start_auth_mask |= s_bit
        for offset, ch in enumerate(pat):
            b = bit + offset
            char_masks[ord(ch)] |= 1 << b
            if offset > 0:
                cont_mask |= 1 << b
        acc_bit = bit + plen - 1
        accept_mask |= 1 << acc_bit
        accept_kind[acc_bit] = kind
        bit += plen
    return (
        char_masks,
        start_mask,
        start_cred_v1_mask,
        start_auth_mask,
        cont_mask,
        accept_mask,
        accept_kind,
    )


(
    _SO_CHAR_MASKS,
    _SO_START_MASK,
    _SO_START_CRED_V1_MASK,
    _SO_START_AUTH_MASK,
    _SO_CONT_MASK,
    _SO_ACCEPT_MASK,
    _SO_ACCEPT_KIND,
) = _build_shiftor_tables()

_MAX_OPT_EXPLICIT_ACTIVE = 256


def _scan_optional_csi_body(
    raw_view: _MappedView,
    view: _MappedView,
    pos_after_prefix: int,
    kind: int,
    prefix_start_orig: int,
    prefix_prev_char: str,
    strip_cs: bool,
    out_spans: list[tuple[int, int]],
    advance_quotes_fn: object,
    cs_term_cache: dict[tuple[int, bool], int],
) -> int:
    """Scan a credential/auth/v1 body across optional CSI/nF/2-byte ESC final bytes.

    Returns a monotonic watermark index in ``view.text`` up to which no subsequent prefix of
    the same ``kind`` can produce a distinct match, guaranteeing strictly O(N) total work.
    """
    s = view.text
    os_ = view.orig_starts
    oe_ = view.orig_ends
    lvl = view.bs_level
    n = len(s)
    seven_bit_cs = _SEVEN_BIT_CS_MAP
    c1_cs = _C1_CS_MAP
    ctrl_run_match = _NON_ANSI_CTRL_RUN_RE.match

    def _scan_cs_cached(body_start: int, allow_bel: bool) -> int:
        ckey = (body_start, allow_bel)
        end = cs_term_cache.get(ckey)
        if end is None:
            end = _scan_control_string_term(s, body_start, allow_bel, [-1, -1])
            cs_term_cache[ckey] = end
        return end

    def _next_tok(pos: int) -> tuple[bool, str, int, int, int, int] | None:
        """Return ``(is_opt, ch, cur_os, cur_oe, ch_idx, next_pos)`` skipping controls & standard SGR."""
        p = pos
        while p < n:
            ch = s[p]
            code = ord(ch)
            if code == 0x1B:
                if p + 1 >= n:
                    p += 1
                    continue
                nxt = s[p + 1]
                if nxt == "[":
                    if s.startswith(REDACTED, p + 1):
                        p += 1
                        continue
                    j = p + 2
                    while j < n and 0x30 <= ord(s[j]) <= 0x3F:
                        j += 1
                    while j < n and 0x20 <= ord(s[j]) <= 0x2F:
                        j += 1
                    if j < n and 0x40 <= ord(s[j]) <= 0x7E:
                        if s.startswith(REDACTED, j):
                            p = j
                            continue
                        if _is_standard_sgr_csi(s, p + 2, j):
                            p = j + 1
                            continue
                        return True, s[j], os_[j], oe_[j], j, j + 1
                    # [R6-CRITICAL-2] Aborted \x1b[ (no final byte): strip 2-byte introducer.
                    p += 2
                    continue
                cs_kind = seven_bit_cs.get(nxt, _CS_KIND_NONE)
                if cs_kind != _CS_KIND_NONE:
                    if not strip_cs:
                        p += 2
                        continue
                    allow_bel = cs_kind == _CS_KIND_OSC
                    end = _scan_cs_cached(p + 2, allow_bel)
                    p = end if end >= 0 else p + 1
                    continue
                nxt_code = ord(nxt)
                if 0x20 <= nxt_code <= 0x2F:
                    j = p + 1
                    lim = min(n, p + 1 + _MAX_ESC_NF_INTERMEDIATES)
                    while j < lim and 0x20 <= ord(s[j]) <= 0x2F:
                        j += 1
                    if j > p + 1 and j < n and 0x30 <= ord(s[j]) <= 0x7E:
                        if s.startswith(REDACTED, j):
                            p = j
                            continue
                        return True, s[j], os_[j], oe_[j], j, j + 1
                    p += 1
                    continue
                if _is_2byte_ecma48_esc_char(nxt):
                    # [R6-CRITICAL-3] Treat 2-byte ESC final char as optional!
                    return True, nxt, os_[p + 1], oe_[p + 1], p + 1, p + 2
                p += 1
                continue
            if code == 0x9B:
                j = p + 1
                while j < n and 0x30 <= ord(s[j]) <= 0x3F:
                    j += 1
                while j < n and 0x20 <= ord(s[j]) <= 0x2F:
                    j += 1
                if j < n and 0x40 <= ord(s[j]) <= 0x7E:
                    if s.startswith(REDACTED, j):
                        p = j
                        continue
                    if _is_standard_sgr_csi(s, p + 1, j):
                        p = j + 1
                        continue
                    return True, s[j], os_[j], oe_[j], j, j + 1
                p += 1
                continue
            if code in c1_cs:
                if not strip_cs:
                    p += 1
                    continue
                allow_bel = c1_cs[code] == _CS_KIND_OSC
                end = _scan_cs_cached(p + 1, allow_bel)
                p = end if end >= 0 else p + 1
                continue
            if (
                (code <= 0x1F and code not in (0x09, 0x0A, 0x0D))
                or code == 0x7F
                or (0x80 <= code <= 0x9F)
                or code == 0xFFFD
                or (0xD800 <= code <= 0xDFFF)
            ):
                m_run = ctrl_run_match(s, p)
                p = m_run.end() if m_run is not None else p + 1
                continue
            return False, ch, os_[p], oe_[p], p, p + 1
        return None

    # 1. Credential prefix body (sk_test_..., pk_live_..., whsec_..., wgt_...)
    if kind == _SO_KIND_CRED:
        body_chars: list[str] = []
        body_oes: list[int] = []
        p = pos_after_prefix
        stopped_non_body = True
        stop_pos = n
        while p < n:
            tok = _next_tok(p)
            if tok is None:
                stop_pos = n
                break
            is_opt, ch, _cur_os, cur_oe, ch_idx, nxt_p = tok
            if not is_opt and ch == "%":
                if _is_valid_percent_at(s, ch_idx):
                    dec_byte = (_hex_value(s[ch_idx + 1]) << 4) | _hex_value(s[ch_idx + 2])
                    if (
                        dec_byte <= 0x20
                        or dec_byte == 0x7F
                        or (dec_byte < 0x80 and chr(dec_byte) in _CREDENTIAL_DELIMITERS)
                    ):
                        stop_pos = ch_idx
                        break
                    body_chars.append(s[ch_idx : ch_idx + 3])
                    body_oes.append(oe_[ch_idx + 2])
                    p = ch_idx + 3
                    continue
                body_chars.append("%")
                body_oes.append(cur_oe)
                p = nxt_p
                continue
            if not is_opt and ch == "\\" and ch_idx + 1 < n and s[ch_idx + 1] == "/":
                body_chars.append("\\/")
                body_oes.append(oe_[ch_idx + 1])
                p = ch_idx + 2
                continue
            if _is_credential_body_char(ch):
                body_chars.append(ch)
                body_oes.append(cur_oe)
                p = nxt_p
                continue
            if is_opt:
                p = nxt_p
                continue
            stopped_non_body = True
            stop_pos = ch_idx
            break
        if body_chars:
            core_len = len(body_chars)
            if stopped_non_body:
                trimmed = core_len
                while trimmed > 0 and body_chars[trimmed - 1] == ".":
                    trimmed -= 1
                if trimmed > 0:
                    core_len = trimmed
            stars = core_len
            while stars > 0 and body_chars[stars - 1] == "*":
                stars -= 1
            if stars > 0:
                out_spans.append((prefix_start_orig, body_oes[core_len - 1]))
                return p
            # All-star masked placeholder (e.g. pk_test_****): monotonic advance to p.
            return p
        return stop_pos

    # 2. Webhook v1=<hex>=16+ body
    if kind == _SO_KIND_V1:
        p = pos_after_prefix
        saw_sep = False
        sep_pos = -1
        while p < n:
            tok = _next_tok(p)
            if tok is None:
                return n
            is_opt, ch, _cur_os, _cur_oe, ch_idx, nxt_p = tok
            if not saw_sep and prefix_prev_char in ('"', "'") and ch == prefix_prev_char:
                p = nxt_p
                prefix_prev_char = ""
                continue
            if ch in _V1_WHITESPACE:
                p = nxt_p
                continue
            if ch in ("=", ":"):
                saw_sep = True
                sep_pos = ch_idx
                p = nxt_p
                break
            if is_opt:
                p = nxt_p
                continue
            return ch_idx
        if not saw_sep:
            return n
        # Skip optional whitespace and optional opening quote before hex
        while p < n:
            tok = _next_tok(p)
            if tok is None:
                return n
            is_opt, ch, _cur_os, _cur_oe, _ch_idx, nxt_p = tok
            if ch in _V1_WHITESPACE:
                p = nxt_p
                continue
            if not is_opt and ch in ('"', "'"):
                p = nxt_p
                break
            if is_opt and not _is_hex_code(ord(ch)):
                p = nxt_p
                continue
            break
        hex_count = 0
        hex_start_orig = -1
        hex_end_orig = -1
        while p < n:
            tok = _next_tok(p)
            if tok is None:
                break
            is_opt, ch, cur_os, cur_oe, ch_idx, nxt_p = tok
            if _is_hex_code(ord(ch)):
                added_hex = 1
                span_os = cur_os
                if is_opt:
                    k = ch_idx
                    while k > p and 0x30 <= ord(s[k - 1]) <= 0x39:
                        k -= 1
                    if k < ch_idx:
                        if k >= p + 2 and s[k - 2] == "\x1b" and s[k - 1] == "[":
                            added_hex = (ch_idx - k) + 1
                            span_os = os_[k - 2]
                        elif k >= p + 1 and s[k - 1] == "\x9b":
                            added_hex = (ch_idx - k) + 1
                            span_os = os_[k - 1]
                if hex_start_orig == -1:
                    hex_start_orig = span_os
                hex_end_orig = cur_oe
                hex_count += added_hex
                p = nxt_p
                continue
            if is_opt:
                p = nxt_p
                continue
            break
        if hex_count >= 16 and hex_start_orig >= 0:
            out_spans.append((hex_start_orig, hex_end_orig))
            return p
        return sep_pos

    # 3. Auth scheme body (Bearer / Basic / Token / HMAC-SHA256)
    p = pos_after_prefix
    saw_sep = False
    last_sep_pos = -1
    first_non_sep_pos = n
    while p < n:
        tok = _next_tok(p)
        if tok is None:
            return n
        is_opt, ch, _cur_os, _cur_oe, ch_idx, nxt_p = tok
        if (not is_opt and ch in _AUTH_SEPARATORS) or ch == ":":
            saw_sep = True
            last_sep_pos = ch_idx
            p = nxt_p
            continue
        if is_opt and not saw_sep:
            p = nxt_p
            continue
        first_non_sep_pos = ch_idx
        break
    if not saw_sep:
        return first_non_sep_pos

    tok0 = _next_tok(p)
    if tok0 is None:
        return n
    is_opt0, ch0, _os0, _oe0, idx0, nxt0 = tok0
    quoted = False
    quote_ch = ""
    quote_lvl = 0
    if not is_opt0 and ch0 in ('"', "'"):
        q_lvl = lvl[idx0]
        if q_lvl == 0:
            quoted = True
            quote_ch = ch0
            quote_lvl = 0
            p = nxt0
        else:
            _, vqt = advance_quotes_fn(idx0)  # type: ignore[operator]
            if not vqt.is_open(ch0, _QUOTE_DECODED, q_lvl):
                quoted = True
                quote_ch = ch0
                quote_lvl = q_lvl
                p = nxt0
            else:
                return last_sep_pos

    body_chars = []
    body_oss: list[int] = []
    body_oes = []
    first_mandatory_idx = -1
    all_mandatory_contiguous = True
    last_mandatory_idx = -1
    stopped_idx = n
    while p < n:
        tok = _next_tok(p)
        if tok is None:
            stopped_idx = n
            break
        is_opt, ch, cur_os, cur_oe, ch_idx, nxt_p = tok
        if (
            quoted
            and not is_opt
            and ch == quote_ch
            and (quote_lvl == 0 or lvl[ch_idx] == quote_lvl or lvl[ch_idx] == 0)
        ):
            stopped_idx = ch_idx
            break
        if not is_opt and s.startswith(REDACTED, ch_idx):
            for rk in range(len(REDACTED)):
                body_chars.append(REDACTED[rk])
                body_oss.append(os_[ch_idx + rk])
                body_oes.append(oe_[ch_idx + rk])
            all_mandatory_contiguous = False
            p = ch_idx + len(REDACTED)
            continue
        if not is_opt and ch == "\\" and ch_idx + 1 < n and s[ch_idx + 1] == "/":
            body_chars.append("\\")
            body_oss.append(cur_os)
            body_oes.append(cur_oe)
            body_chars.append("/")
            body_oss.append(os_[ch_idx + 1])
            body_oes.append(oe_[ch_idx + 1])
            all_mandatory_contiguous = False
            p = ch_idx + 2
            continue
        if _is_credential_body_char(ch):
            if not is_opt:
                if first_mandatory_idx == -1:
                    first_mandatory_idx = ch_idx
                elif last_mandatory_idx + 1 != ch_idx:
                    all_mandatory_contiguous = False
                last_mandatory_idx = ch_idx
            else:
                all_mandatory_contiguous = False
            body_chars.append(ch)
            body_oss.append(cur_os)
            body_oes.append(cur_oe)
            p = nxt_p
            continue
        if is_opt:
            p = nxt_p
            continue
        stopped_idx = ch_idx
        break

    if not body_chars:
        return last_sep_pos

    core_len = len(body_chars)
    while core_len > 0 and body_chars[core_len - 1] == ".":
        core_len -= 1
    if core_len <= 0:
        return last_sep_pos

    token_str = "".join(body_chars[:core_len])
    if token_str.lower() in ("bearer", "basic", "token", "hmac-sha256"):
        return last_sep_pos

    # RFC 9110 Basic/Bearer challenge parameter exemption (zero FP on colored WWW-Authenticate)
    if not quoted and kind in (_SO_KIND_BASIC, _SO_KIND_BEARER):
        eq_idx = token_str.find("=", 0, min(core_len, _MAX_CHALLENGE_PARAM_LEN + 1))
        if eq_idx > 0 and token_str[:eq_idx].lower() in CHALLENGE_PARAM_NAMES:
            if eq_idx + 1 < core_len:
                if _is_strict_unquoted_challenge_value(token_str, eq_idx + 1, core_len):
                    return p
            elif all_mandatory_contiguous and first_mandatory_idx >= 0 and stopped_idx == first_mandatory_idx + core_len:
                rqt, vqt = advance_quotes_fn(first_mandatory_idx)  # type: ignore[operator]
                if _is_rfc9110_challenge_param_at(view, rqt, vqt, first_mandatory_idx, stopped_idx):
                    return p

    redact_len = core_len
    if kind == _SO_KIND_BASIC:
        if not quoted:
            basic_len = 0
            while basic_len < core_len and _is_basic_token_char(ord(token_str[basic_len])):
                basic_len += 1
            if basic_len < core_len:
                boundary_ok = False
                if basic_len > 0:
                    stop_ch = token_str[basic_len]
                    if stop_ch == "%":
                        if _is_valid_percent_at(token_str, basic_len):
                            pct_byte = (_hex_value(token_str[basic_len + 1]) << 4) | _hex_value(
                                token_str[basic_len + 2]
                            )
                            boundary_ok = not _is_basic_token_char(pct_byte)
                    elif not _is_ascii_alnum(ord(stop_ch)):
                        boundary_ok = True
                if not boundary_ok:
                    return last_sep_pos
                redact_len = basic_len
        should_redact = _looks_like_basic_token(token_str[:redact_len])
    elif kind == _SO_KIND_HMAC:
        should_redact = (
            not _is_redacted_placeholder_token(token_str)
            and not _is_auth_prose_word(token_str)
            and (":" in token_str or len(token_str) >= 6)
        )
    else:
        should_redact = _looks_like_bearer_token(token_str)

    if should_redact:
        out_spans.append((body_oss[0], body_oes[redact_len - 1]))
        return p
    return last_sep_pos


def _collect_optional_csi_spans(
    raw_view: _MappedView,
    view: _MappedView,
    explicit_matcher: _AhoCorasickMatcher | None,
    out_spans: list[tuple[int, int]],
    *,
    strip_cs: bool = True,
) -> bool:
    """Single-pass O(N) Shift-Or + explicit-trie scanner treating CSI/nF/2-byte ESC final bytes as optional."""
    s = view.text
    n = len(s)
    if n == 0:
        return False
    os_ = view.orig_starts
    oe_ = view.orig_ends

    char_masks = _SO_CHAR_MASKS
    start_mask = _SO_START_MASK
    start_cred_v1 = _SO_START_CRED_V1_MASK
    start_auth = _SO_START_AUTH_MASK
    cont_mask = _SO_CONT_MASK
    accept_mask = _SO_ACCEPT_MASK
    accept_kind = _SO_ACCEPT_KIND

    seven_bit_cs = _SEVEN_BIT_CS_MAP
    c1_cs = _C1_CS_MAP
    ctrl_run_match = _NON_ANSI_CTRL_RUN_RE.match
    cs_term_cache: dict[tuple[int, bool], int] = {}

    def _scan_cs_cached(body_start: int, allow_bel: bool) -> int:
        ckey = (body_start, allow_bel)
        end = cs_term_cache.get(ckey)
        if end is None:
            end = _scan_control_string_term(s, body_start, allow_bel, [-1, -1])
            cs_term_cache[ckey] = end
        return end

    mask = 0
    bit_starts: dict[int, int] = {}
    bit_prev_ch: dict[int, str] = {}

    exp_next: list[dict[str, int]] | None = None
    exp_end: list[bool] | None = None
    exp_active: dict[int, int] = {}
    lead_pad = 32
    if explicit_matcher is not None:
        exp_next, exp_end = explicit_matcher.get_optional_csi_trie()
        if len(exp_next) <= 1:
            exp_next = None
            exp_end = None
        elif explicit_matcher.max_pattern_length + 2 > lead_pad:
            lead_pad = explicit_matcher.max_pattern_length + 2

    raw_qt: _QuoteTracker | None = None
    view_qt: _QuoteTracker | None = None
    raw_idx = 0
    raw_len = len(raw_view.text)

    def _advance_quotes(view_idx: int) -> tuple[_QuoteTracker, _QuoteTracker]:
        nonlocal raw_qt, view_qt, raw_idx
        if raw_qt is None:
            raw_qt = _QuoteTracker(raw_view)
        if view_qt is None:
            view_qt = _QuoteTracker(view)
        orig_pos = os_[view_idx]
        raw_os = raw_view.orig_starts
        while raw_idx < raw_len and raw_os[raw_idx] < orig_pos:
            raw_idx += 1
        raw_qt.advance_to(raw_idx)
        view_qt.advance_to(view_idx)
        return raw_qt, view_qt

    prev_m_oe = -1
    prev_m_code = 0
    prev_m_ch = ""
    max_end_by_kind = [-1, -1, -1, -1, -1, -1]
    find_str = s.find
    next_esc_pos = find_str("\x1b", 0)
    next_c1_csi = find_str("\x9b", 0)

    i = 0
    while i < n:
        # [R6-CRITICAL-1] C-speed window jump over plain text whenever no prefix/explicit match is active.
        if mask == 0 and not exp_active:
            if next_esc_pos != -1 and next_esc_pos < i:
                next_esc_pos = find_str("\x1b", i)
            if next_c1_csi != -1 and next_c1_csi < i:
                next_c1_csi = find_str("\x9b", i)
            if next_esc_pos == -1:
                nearest = next_c1_csi
            elif next_c1_csi == -1:
                nearest = next_esc_pos
            else:
                nearest = next_esc_pos if next_esc_pos < next_c1_csi else next_c1_csi
            if nearest == -1:
                break
            target = nearest - lead_pad
            if target > i:
                # Never jump past an active credential/auth/v1 prefix whose separator or body run
                # extends to `target` (e.g. "Bearer" + ":"*50, "sk_test_" + "A"*50, "v1=" + "0"*50).
                prev_ch = s[target - 1]
                if (
                    prev_ch in _V1_WHITESPACE
                    or prev_ch in _AUTH_SEPARATORS
                    or prev_ch in (":", "=", '"', "'")
                    or _is_credential_body_char(prev_ch)
                ):
                    new_target = target
                    last_ws = -1
                    for ws_c in (" ", "\t", "\n", "\r", "\x0b", "\x0c"):
                        pos_ws = s.rfind(ws_c, i, target)
                        if pos_ws > last_ws:
                            last_ws = pos_ws
                    last_ce = s.rfind(":", i, target)
                    pos_eq = s.rfind("=", i, target)
                    if pos_eq > last_ce:
                        last_ce = pos_eq
                    for sep_cand in (last_ws, last_ce):
                        if sep_cand < i:
                            continue
                        ws_back = sep_cand
                        while ws_back > i and (
                            s[ws_back - 1] in _V1_WHITESPACE
                            or s[ws_back - 1] in _AUTH_SEPARATORS
                            or s[ws_back - 1] in (":", "=", '"', "'")
                        ):
                            ws_back -= 1
                        kw_start = max(i, ws_back - 14)
                        kw_slice = s[kw_start:ws_back].lower()
                        if (
                            kw_slice.endswith("bearer")
                            or kw_slice.endswith("basic")
                            or kw_slice.endswith("token")
                            or kw_slice.endswith("hmac-sha256")
                            or kw_slice.endswith("v1")
                        ):
                            if kw_start < new_target:
                                new_target = kw_start
                    last_cred_break = last_ws
                    for brk_c in (",", ";", '"', "'", "{", "}", "[", "]", "(", ")", "<", ">"):
                        pos_b = s.rfind(brk_c, max(i, last_cred_break + 1), new_target)
                        if pos_b > last_cred_break:
                            last_cred_break = pos_b
                    after_break = max(i, last_cred_break + 1)
                    if after_break < new_target and s.find("_", after_break, new_target) != -1:
                        m_cred = _CRED_LEAD_RE.search(s, after_break, new_target)
                        if m_cred is not None:
                            cand_t = max(i, m_cred.start() - 1)
                            if cand_t < new_target:
                                new_target = cand_t
                    target = new_target
                if target > i:
                    i = target
                    prev_m_oe = oe_[i - 1]
                    prev_m_code = ord(s[i - 1])
                    prev_m_ch = s[i - 1]

        ch = s[i]
        code = ord(ch)
        is_opt = False
        cur_idx = i
        next_i = i + 1

        if code == 0x1B:
            if i + 1 >= n:
                i += 1
                continue
            nxt = s[i + 1]
            if nxt == "[":
                if s.startswith(REDACTED, i + 1):
                    i += 1
                    continue
                j = i + 2
                while j < n and 0x30 <= ord(s[j]) <= 0x3F:
                    j += 1
                while j < n and 0x20 <= ord(s[j]) <= 0x2F:
                    j += 1
                if j < n and 0x40 <= ord(s[j]) <= 0x7E:
                    if s.startswith(REDACTED, j):
                        i = j
                        continue
                    is_opt = True
                    cur_idx = j
                    ch = s[j]
                    code = ord(ch)
                    next_i = j + 1
                else:
                    # [R6-CRITICAL-2] Aborted \x1b[ (no final byte): strip 2-byte introducer.
                    i += 2
                    continue
            elif nxt in seven_bit_cs:
                if (
                    i + 3 < n
                    and s[i + 2] == "\x1b"
                    and s[i + 3] == nxt
                ):
                    m_cs_run = _ESC_CS_RUN_RES[nxt].match(s, i)
                    if m_cs_run is not None:
                        run_end = m_cs_run.end()
                        if not strip_cs:
                            i = run_end
                            continue
                        keep_bytes = 4 if exp_next is None else (lead_pad * 2)
                        if run_end - i > keep_bytes + 2:
                            i = run_end - keep_bytes
                            mask = 0
                            bit_starts = {}
                            bit_prev_ch = {}
                            exp_active = {}
                            prev_m_oe = oe_[i - 1]
                            prev_m_code = ord(nxt)
                            prev_m_ch = nxt
                            continue
                if not strip_cs:
                    i += 2
                    continue
                allow_bel = seven_bit_cs[nxt] == _CS_KIND_OSC
                end = _scan_cs_cached(i + 2, allow_bel)
                i = end if end >= 0 else i + 1
                continue
            else:
                nxt_code = ord(nxt)
                if 0x20 <= nxt_code <= 0x2F:
                    j = i + 1
                    lim = min(n, i + 1 + _MAX_ESC_NF_INTERMEDIATES)
                    while j < lim and 0x20 <= ord(s[j]) <= 0x2F:
                        j += 1
                    if j > i + 1 and j < n and 0x30 <= ord(s[j]) <= 0x7E:
                        if s.startswith(REDACTED, j):
                            i = j
                            continue
                        is_opt = True
                        cur_idx = j
                        ch = s[j]
                        code = ord(ch)
                        next_i = j + 1
                    else:
                        i += 1
                        continue
                elif _is_2byte_ecma48_esc_char(nxt):
                    # [R6-CRITICAL-3] Treat 2-byte ESC final char as optional!
                    is_opt = True
                    cur_idx = i + 1
                    ch = nxt
                    code = nxt_code
                    next_i = i + 2
                else:
                    i += 1
                    continue
        elif code == 0x9B:
            j = i + 1
            while j < n and 0x30 <= ord(s[j]) <= 0x3F:
                j += 1
            while j < n and 0x20 <= ord(s[j]) <= 0x2F:
                j += 1
            if j < n and 0x40 <= ord(s[j]) <= 0x7E:
                if s.startswith(REDACTED, j):
                    i = j
                    continue
                is_opt = True
                cur_idx = j
                ch = s[j]
                code = ord(ch)
                next_i = j + 1
            else:
                i += 1
                continue
        elif code in c1_cs:
            if not strip_cs:
                i += 1
                continue
            allow_bel = c1_cs[code] == _CS_KIND_OSC
            end = _scan_cs_cached(i + 1, allow_bel)
            i = end if end >= 0 else i + 1
            continue
        elif (
            (code <= 0x1F and code not in (0x09, 0x0A, 0x0D))
            or code == 0x7F
            or (0x80 <= code <= 0x9F)
            or code == 0xFFFD
            or (0xD800 <= code <= 0xDFFF)
        ):
            m_run = ctrl_run_match(s, i)
            i = m_run.end() if m_run is not None else i + 1
            continue

        cur_os = os_[cur_idx]
        cur_oe = oe_[cur_idx]
        low_code = code | 0x20 if 0x41 <= code <= 0x5A else code
        cm = char_masks[low_code] if low_code < 128 else 0

        if not is_opt:
            # Mandatory visible char transition
            if mask == 0:
                if cm & start_mask:
                    allowed = 0
                    if prev_m_oe != cur_os or not _is_ascii_alnum(prev_m_code):
                        allowed |= start_cred_v1
                    if prev_m_oe != cur_os or (not _is_ascii_alnum(prev_m_code) and prev_m_code != 0x5F):
                        allowed |= start_auth
                    next_mask = allowed & cm
                    if next_mask:
                        bit_starts = {}
                        bit_prev_ch = {}
                        tmp = next_mask
                        while tmp:
                            lsb = tmp & -tmp
                            b = lsb.bit_length() - 1
                            bit_starts[b] = cur_os
                            bit_prev_ch[b] = prev_m_ch
                            tmp ^= lsb
                        mask = next_mask
            else:
                allowed = 0
                if prev_m_oe != cur_os or not _is_ascii_alnum(prev_m_code):
                    allowed |= start_cred_v1
                if prev_m_oe != cur_os or (not _is_ascii_alnum(prev_m_code) and prev_m_code != 0x5F):
                    allowed |= start_auth
                next_mask = (((mask << 1) & cont_mask) | allowed) & cm
                if next_mask:
                    new_starts: dict[int, int] = {}
                    new_prev: dict[int, str] = {}
                    tmp = next_mask
                    while tmp:
                        lsb = tmp & -tmp
                        b = lsb.bit_length() - 1
                        if lsb & start_mask:
                            new_starts[b] = cur_os
                            new_prev[b] = prev_m_ch
                        else:
                            new_starts[b] = bit_starts[b - 1]
                            new_prev[b] = bit_prev_ch[b - 1]
                        tmp ^= lsb
                    bit_starts = new_starts
                    bit_prev_ch = new_prev
                    mask = next_mask
                else:
                    mask = 0
                    bit_starts = {}
                    bit_prev_ch = {}

            # Explicit secret direct-trie mandatory transition
            if exp_next is not None and exp_end is not None:
                next_exp: dict[int, int] = {}
                if exp_active:
                    for st, st_os in exp_active.items():
                        nxt_st = exp_next[st].get(ch)
                        if nxt_st is not None:
                            prev_st_os = next_exp.get(nxt_st)
                            if prev_st_os is None or st_os < prev_st_os:
                                next_exp[nxt_st] = st_os
                            if exp_end[nxt_st]:
                                out_spans.append((st_os, cur_oe))
                nxt0 = exp_next[0].get(ch)
                if nxt0 is not None:
                    prev_st_os = next_exp.get(nxt0)
                    if prev_st_os is None or cur_os < prev_st_os:
                        next_exp[nxt0] = cur_os
                    if exp_end[nxt0]:
                        out_spans.append((cur_os, cur_oe))
                exp_active = next_exp

            prev_m_oe = cur_oe
            prev_m_code = code
            prev_m_ch = ch
        else:
            # Optional CSI / nF / 2-byte ESC final byte: keep existing mask/active OR advance on ch!
            adv = (((mask << 1) & cont_mask) | start_mask) & cm
            new_bits = adv & ~mask
            if new_bits:
                if mask == 0:
                    bit_starts = {}
                    bit_prev_ch = {}
                updates: list[tuple[int, int, str]] = []
                tmp = new_bits
                while tmp:
                    lsb = tmp & -tmp
                    b = lsb.bit_length() - 1
                    if lsb & start_mask:
                        cand_os = cur_os
                        cand_pch = prev_m_ch
                    else:
                        cand_os = bit_starts[b - 1]
                        cand_pch = bit_prev_ch[b - 1]
                    updates.append((b, cand_os, cand_pch))
                    tmp ^= lsb
                for b, cand_os, cand_pch in updates:
                    bit_starts[b] = cand_os
                    bit_prev_ch[b] = cand_pch
                mask |= new_bits

            # Explicit secret direct-trie optional transition
            if exp_next is not None and exp_end is not None:
                additions: list[tuple[int, int]] = []
                if exp_active:
                    for st, st_os in exp_active.items():
                        nxt_st = exp_next[st].get(ch)
                        if nxt_st is not None:
                            additions.append((nxt_st, st_os))
                            if exp_end[nxt_st]:
                                out_spans.append((st_os, cur_oe))
                nxt0 = exp_next[0].get(ch)
                if nxt0 is not None:
                    additions.append((nxt0, cur_os))
                    if exp_end[nxt0]:
                        out_spans.append((cur_os, cur_oe))
                for nxt_st, st_os in additions:
                    prev_st_os = exp_active.get(nxt_st)
                    if prev_st_os is None or st_os < prev_st_os:
                        exp_active[nxt_st] = st_os
                if len(exp_active) > _MAX_OPT_EXPLICIT_ACTIVE:
                    return True

        # Check newly accepted Shift-Or prefixes with per-kind monotonic watermarks!
        acc_hits = mask & accept_mask if not is_opt else (adv & accept_mask)
        if acc_hits:
            tmp = acc_hits
            while tmp:
                lsb = tmp & -tmp
                b = lsb.bit_length() - 1
                kind = accept_kind[b]
                if next_i > max_end_by_kind[kind]:
                    pref_os = bit_starts[b]
                    pref_pch = bit_prev_ch[b]
                    end_p = _scan_optional_csi_body(
                        raw_view,
                        view,
                        next_i,
                        kind,
                        pref_os,
                        pref_pch,
                        strip_cs,
                        out_spans,
                        _advance_quotes,
                        cs_term_cache,
                    )
                    if end_p > max_end_by_kind[kind]:
                        max_end_by_kind[kind] = end_p
                tmp ^= lsb

        i = next_i

    return False


def _collect_all_spans(
    views: list[_MappedView],
    explicit_matcher: _AhoCorasickMatcher | None,
) -> tuple[list[tuple[int, int]], bool]:
    if not views:
        return [], False
    raw_view = views[0]
    spans: list[tuple[int, int]] = []
    for view in views:
        if explicit_matcher is not None:
            explicit_matcher.collect_spans(view, spans)
        _collect_auth_scheme_spans(raw_view, view, spans)
        _collect_v1_hex_spans(view, spans)
        _collect_credential_prefix_spans(view, spans)
        if _OPT_ESC_TRIGGER_RE.search(view.text) is not None:
            if _collect_optional_csi_spans(raw_view, view, explicit_matcher, spans, strip_cs=True):
                return spans, True
            if _ANY_CS_INTRO_RE.search(view.text) is not None:
                if _collect_optional_csi_spans(raw_view, view, explicit_matcher, spans, strip_cs=False):
                    return spans, True
    return spans, False


def _redact_explicit_secrets_only(text: str, control_secrets: Sequence[str]) -> str:
    if not text or not control_secrets:
        return text
    expanded = _expand_explicit_secrets(control_secrets)
    if not expanded:
        return text
    matcher = _AhoCorasickMatcher(expanded)
    views, exceeded = _build_mapped_views(text, include_control_views=True, explicit_matcher=matcher)
    if exceeded:
        return REDACTED
    spans: list[tuple[int, int]] = []
    for view in views:
        matcher.collect_spans(view, spans)
    if not spans:
        return text
    return _apply_spans(text, spans)


def redact_secrets(text: str | None, secrets: Sequence[str] = ()) -> str:
    """Redact Paymos credentials, auth schemes, webhook ``v1=`` signatures, and explicit secrets in O(N)."""
    if not isinstance(text, str) or not text:
        return ""

    expanded = _expand_explicit_secrets(secrets)
    matcher = _AhoCorasickMatcher(expanded) if expanded else None
    if _CTRL_OR_REPL_RE.search(text) is None:
        raw_simple_dq = (
            text.count('"')
            if (
                '\\"' not in text
                and "'" not in text
                and "\n" not in text
                and "\r" not in text
            )
            else -1
        )
        if "\\" not in text and "%" not in text:
            if not _has_plausible_builtin_candidate(
                text,
                simple_dq_count=raw_simple_dq,
            ) and (matcher is None or not matcher.has_match(text)):
                return text
        else:
            needs_mat, probe_exc = _probe_text_decodes(
                text,
                MAX_DECODE_PASSES,
                matcher,
                {},
                simple_dq_count=raw_simple_dq,
            )
            if probe_exc:
                return REDACTED
            if not needs_mat:
                return text

    views, exceeded = _build_mapped_views(text, include_control_views=True, explicit_matcher=matcher)
    if exceeded:
        return REDACTED

    spans, scan_exceeded = _collect_all_spans(views, matcher)
    if scan_exceeded:
        return REDACTED
    if not spans:
        return text
    result = _apply_spans(text, spans)

    check_views, check_exceeded = _build_mapped_views(
        result, include_control_views=True, explicit_matcher=matcher
    )
    if check_exceeded:
        return REDACTED
    check_spans, check_scan_exceeded = _collect_all_spans(check_views, matcher)
    if check_scan_exceeded or check_spans:
        return REDACTED
    return result


def sanitize_for_display(text: str | None, secrets: Sequence[str] = ()) -> str:
    """Redact secrets BEFORE stripping ANSI/controls/surrogates, then re-verify in O(N) time."""
    if not isinstance(text, str) or not text:
        return ""
    work = text
    if secrets:
        control_bearing = [
            s
            for s in secrets
            if isinstance(s, str)
            and s
            and (contains_control_char(s) or contains_lone_surrogate(s))
        ]
        if control_bearing:
            work = _redact_explicit_secrets_only(work, control_bearing)
    work = redact_secrets(work, secrets)
    scrubbed = scrub_control_chars(work)
    return redact_secrets(scrubbed, secrets).strip()


def _compute_safe_slice_cut(sanitized: str, budget: int, *, trim_trailing_space: bool) -> int:
    cut = max(0, min(budget, len(sanitized)))
    marker_len = len(REDACTED)
    search_pos = 0
    while True:
        found = sanitized.find(REDACTED, search_pos)
        if found == -1 or found >= cut:
            break
        if found < cut < found + marker_len:
            cut = found
            break
        search_pos = found + marker_len
    if trim_trailing_space:
        while cut > 0 and sanitized[cut - 1] == " ":
            cut -= 1
    return cut


def redact_and_truncate(
    text: str | None,
    max_len: int,
    secrets: Sequence[str] = (),
    *,
    ellipsis: str = "...",
) -> str:
    """Redact secrets, scrub controls/surrogates, and truncate to ``<= max_len`` safely."""
    if isinstance(max_len, bool) or not isinstance(max_len, int) or max_len < 0:
        raise ValueError("max_len must be a non-negative integer.")
    if not isinstance(ellipsis, str):
        raise TypeError("ellipsis must be a string.")
    if contains_lone_surrogate(ellipsis):
        raise ValueError("ellipsis must be valid UTF-8 without lone surrogates.")
    if max_len == 0 or not isinstance(text, str) or not text:
        return ""

    sanitized = sanitize_for_display(text, secrets)
    if len(sanitized) <= max_len:
        return sanitized

    scrubbed_ellipsis = sanitize_for_display(ellipsis, secrets)
    ellipsis_was_redacted = (
        redact_secrets(ellipsis, secrets) != ellipsis
        or redact_secrets(scrub_control_chars(ellipsis), secrets) != scrub_control_chars(ellipsis)
    )
    clean_ellipsis = "..." if ellipsis_was_redacted else scrubbed_ellipsis
    eff_ellipsis = clean_ellipsis if len(clean_ellipsis) <= max_len else ""

    cut = _compute_safe_slice_cut(
        sanitized,
        max_len - len(eff_ellipsis),
        trim_trailing_space=bool(eff_ellipsis),
    )
    combined = sanitized[:cut] + eff_ellipsis
    if not contains_control_char(combined) and redact_secrets(combined, secrets) == combined:
        return combined

    return REDACTED if len(REDACTED) <= max_len else ""
