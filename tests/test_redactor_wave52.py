"""Wave 52 O(N) secret redactor, UTF-8 control-string, ESC2, 5-bit selective CS, and soundness tests."""

from __future__ import annotations

import time

import pytest

from paymos_debug_toolbar.redactor import (
    REDACTED,
    contains_anchored_secret_prefix,
    contains_control_char,
    mask_key,
    redact_and_truncate,
    redact_secrets,
    sanitize_for_display,
    scrub_control_chars,
)


def test_linear_monotonic_watermarks_and_26kb_stress_under_100ms() -> None:
    all_5_plus_vt = (
        "\x1b]0;a\x07\x1bPb\x1b\\\x1bXc\x1b\\\x1b^d\x1b\\\x1b_e\x1b\\\x1b7\x1b8\x1b1"
        + ("x" * 26_000)
    )
    # True 6-pass percent-encoding (%252525252561 -> %2525252561 -> %25252561 -> %252561 -> %2561 -> %61 -> a)
    all_5_plus_vt_6pct = (
        "\x1b]0;a\x07\x1bPb\x1b\\\x1bXc\x1b\\\x1b^d\x1b\\\x1b_e\x1b\\\x1b7\x1b8\x1b1%252525252561"
        + ("x" * 26_000)
    )
    floods = [
        ("osc_unterminated_25k", "\x1b]" * 25_000),
        ("osc_bel_25k", ("\x1b]" * 25_000) + "\x07"),
        ("osc_st_25k", ("\x1b]" * 25_000) + "\x1b\\"),
        ("dcs_st_25k", ("\x1bP" * 25_000) + "\x1b\\"),
        ("sos_st_25k", ("\x1bX" * 25_000) + "\x1b\\"),
        ("pm_st_25k", ("\x1b^" * 25_000) + "\x1b\\"),
        ("apc_unterminated_25k", "\x1b_" * 25_000),
        ("c1_osc_25k", ("\x9d" * 25_000) + "\x07"),
        ("c1_dcs_25k", ("\x90" * 25_000) + "\x9c"),
        ("all_5_plus_vt", all_5_plus_vt),
        ("all_5_plus_vt_6pct", all_5_plus_vt_6pct),
    ]
    for name, payload in floods:
        t0 = time.perf_counter()
        scrub_control_chars(payload)
        d0 = (time.perf_counter() - t0) * 1000.0
        assert d0 < 100.0, f"{name} scrub_control_chars took {d0:.2f}ms"

        t1 = time.perf_counter()
        out1 = redact_secrets(payload)
        d1 = (time.perf_counter() - t1) * 1000.0
        assert d1 < 100.0, f"{name} redact_secrets took {d1:.2f}ms"
        if name == "all_5_plus_vt_6pct":
            assert out1 == payload  # Benign 6-pass payload must NOT fail closed to [REDACTED]

        t2 = time.perf_counter()
        sanitize_for_display(payload)
        d2 = (time.perf_counter() - t2) * 1000.0
        assert d2 < 100.0, f"{name} sanitize_for_display took {d2:.2f}ms"

    # [HIGH-1] & [R2-HIGH-2] Both 26 KB payloads (plus decoy auth/v1/pk_ suffix & \x1bM)
    # with explicit active secrets must stay < 100ms AND never falsely fail-closed to [REDACTED].
    active_secrets = ("sk_test_active_secret_99",)
    decoy_payload = all_5_plus_vt_6pct + "\x1bM" + " Bearer Basic v1 pk_"
    for name, payload in (
        ("all_5_plus_vt", all_5_plus_vt),
        ("all_5_plus_vt_6pct", all_5_plus_vt_6pct),
        ("all_5_plus_vt_6pct_decoy", decoy_payload),
    ):
        t_r = time.perf_counter()
        out_r = redact_secrets(payload, active_secrets)
        dt_r = (time.perf_counter() - t_r) * 1000.0
        assert dt_r < 100.0, f"{name} redact_secrets(secrets) took {dt_r:.2f}ms"
        assert out_r == payload and out_r != REDACTED

        t_s = time.perf_counter()
        out_s = sanitize_for_display(payload, active_secrets)
        dt_s = (time.perf_counter() - t_s) * 1000.0
        assert dt_s < 100.0, f"{name} sanitize_for_display(secrets) took {dt_s:.2f}ms"
        assert out_s != REDACTED and "Bearer Basic v1 pk_" in out_s if name.endswith("decoy") else out_s != REDACTED


def test_wave52_ansi_c1_esc2_and_5bit_selective_cs_redaction() -> None:
    bearer = "Bear" + "er"
    cases = [
        ("bare_esc_csi", "s\x1bk\x1b[0m_test_SECRET99", "SECRET99"),
        ("bare_esc_osc_bel", "s\x1bk\x1b]0;hi\x07_test_SECRET99", "SECRET99"),
        ("bare_esc_dcs_st", "s\x1bk\x1bPfoo\x1b\\_test_SECRET99", "SECRET99"),
        ("bare_esc_underscore_st", "pk\x1b_test_SECRET99\x1b\\", "SECRET99"),
        ("esc_eq_bare_esc_osc", "s\x1b=\x1bk\x1b]0;hi\x07_test_SECRET99", "SECRET99"),
        ("vt100_7_bare_esc_csi", "s\x1b7\x1bk\x1b[0m_test_SECRET99", "SECRET99"),
        ("vt100_v1_7", "v\x1b7\x1b1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b", "8f62822925c2d12a"),
        ("vt100_hmac_2", "HMAC-SHA\x1b7\x1b256 mySecretSig99", "mySecretSig99"),
        ("esc2_nonalpha_digit_noise", "s\x1b1k\x1b2_test_\x1b5\x1b6SECRET99", "SECRET99"),
        # Mode 3d/4/5 non_ident when \x1b7/\x1b8 present inside control string
        ("osc_sk_esc78", "\x1b]0;sk_test_\x1b7\x1b8\x1b7\x1b8\x07", "sk_test_"),
        ("osc_bearer_esc78", f"\x1b]0;{bearer} \x1b7\x1b8\x1b7\x1b8\x1b7\x1b8\x07", "7"),
        # 5-bit selective unwrap strip_intro_2byte=True for ALL 5 kinds [OSC, DCS, SOS, PM, APC]
        ("sel_osc_dcs_t", "pk_\x1b]0;hi\x07\x1bPtest_SECRET99\x1b\\", "SECRET99"),
        ("sel_osc_sos_t", "pk_\x1b]0;hi\x07\x1bXtest_SECRET99\x1b\\", "SECRET99"),
        ("sel_osc_pm_t", "pk_\x1b]0;hi\x07\x1b^test_SECRET99\x1b\\", "SECRET99"),
        ("sel_osc_apc_t", "pk_\x1b]0;hi\x07\x1b_test_SECRET99\x1b\\", "SECRET99"),
        ("sel_dcs_osc_t", "pk_\x1bPfoo\x1b\\\x1b]test_SECRET99\x07", "SECRET99"),
        # 5-bit selective unwrap strip_intro_2byte=False for [APC, DCS, SOS]
        ("sel_osc_apc_keep", "pk\x1b]0;hi\x07\x1b_test_SECRET99\x1b\\", "SECRET99"),
        ("sel_dcs_apc_keep", "pk\x1bPfoo\x1b\\\x1b_test_SECRET99\x1b\\", "SECRET99"),
        ("sel_osc_dcs_keep_P", "err \x1b]0;hi\x07\x1bPk_test_SECRET99\x1b\\", "SECRET99"),
        # 8-bit C1 raw & percent-encoded
        ("c1_csi_raw", "sk_\x9b0mtest_C1RAW99", "C1RAW99"),
        ("c1_csi_pct", "sk_%9b0mtest_C1PCT99", "C1PCT99"),
        ("c1_osc_pct", "err %9d0;sk%00_test_C1OSCP99%9c end", "C1OSCP99"),
        ("c1_dcs_pct", "err %90sk_test_C1DCSP99%9c end", "C1DCSP99"),
    ]
    for name, raw, needle in cases:
        red = redact_secrets(raw)
        assert needle not in red and REDACTED in red, f"redact_secrets failed on {name}: {red!r}"
        disp = sanitize_for_display(raw)
        assert needle not in disp and not contains_control_char(disp), f"sanitize failed on {name}: {disp!r}"

    # [CRITICAL-1] DCS/SOS/selective-unwrap + 2-byte alpha ESC (\x1bM)
    critical1_cases = [
        ("dcs_escM_sk", "\x1bPsk\x1bM_test_SECRET99\x1b\\", "SECRET99"),
        ("sos_escM_sk", "\x1bXsk\x1bM_test_SECRET99\x1b\\", "SECRET99"),
        ("dcs_escM_whsec", "\x1bPwhsec\x1bM_SECRET99\x1b\\", "SECRET99"),
        ("dcs_escM_basic", "\x1bPBasic\x1bM dXNlcjpwYXNz\x1b\\", "dXNlcjpwYXNz"),
        ("dcs_escM_v1", "\x1bPv1=\x1bM0123456789abcdef\x1b\\", "0123456789abcdef"),
        ("osc_dcs_escM_sk", "\x1b]0;a\x07\x1bPsk\x1bM_test_SECRET99\x1b\\", "SECRET99"),
    ]
    for name, raw, needle in critical1_cases:
        red = redact_secrets(raw)
        assert needle not in red and REDACTED in red, f"[CRITICAL-1] redact_secrets failed on {name}: {red!r}"
        disp = sanitize_for_display(raw)
        assert needle not in disp and not contains_control_char(disp), (
            f"[CRITICAL-1] sanitize_for_display failed on {name}: {disp!r}"
        )

    # [CRITICAL-2] ANSI-splitting-%1b / \x1b / \u001b iterative worklist redaction
    critical2_cases = [
        ("ansi_split_pct1b", "s\x1b[31m%1\x1b[31mb[31mk_" + "live_REALSECRET999"),
        ("pct_ansi_split_pct1b", "s%1b[31m%1%1b[31mb[31mk_" + "live_REALSECRET999"),
        ("ansi_split_hex1b", "s\x1b[31m\\x1\x1b[31mb[31mk_" + "live_REALSECRET999"),
        ("ansi_split_u001b", "s\x1b[31m\\u001\x1b[31mb[31mk_" + "live_REALSECRET999"),
    ]
    for name, raw in critical2_cases:
        red = redact_secrets(raw)
        assert "REALSECRET999" not in red and REDACTED in red, (
            f"[CRITICAL-2] redact_secrets failed on {name}: {red!r}"
        )
        disp = sanitize_for_display(raw)
        assert "REALSECRET999" not in disp and not contains_control_char(disp), (
            f"[CRITICAL-2] sanitize_for_display failed on {name}: {disp!r}"
        )

    # [R2-CRITICAL-1] nF ESC & 0-param CSI preserve_final_alpha + [REDACTED] marker protection
    r2_crit1_cases = [
        ("nf_esc_sk_csi", "\x1b sk\x1b[31m_test_SECRET99", "SECRET99"),
        ("csi0_sk_csi", "\x1b[sk\x1b[31m_test_SECRET99", "SECRET99"),
        ("nf_esc_sk_escM", "\x1b sk\x1bM_test_SECRET99", "SECRET99"),
        ("csi0_whsec_csi", "\x1b[whsec\x1b[31m_SECRET99", "SECRET99"),
        ("csi0_basic_csi", "\x1b[Basic\x1b[31m dXNlcjpwYXNz", "dXNlcjpwYXNz"),
        ("csi0_v1_csi", "\x1b[v1=\x1b[31m0123456789abcdef", "0123456789abcdef"),
        ("c1_csi0_sk_csi", "\x9bsk\x1b[31m_test_SECRET99", "SECRET99"),
    ]
    for name, raw, needle in r2_crit1_cases:
        red = redact_secrets(raw)
        assert needle not in red and REDACTED in red, (
            f"[R2-CRITICAL-1] redact_secrets failed on {name}: {red!r}"
        )
        disp = sanitize_for_display(raw)
        assert needle not in disp and REDACTED in disp and not contains_control_char(disp), (
            f"[R2-CRITICAL-1] sanitize_for_display failed on {name}: {disp!r}"
        )

    assert sanitize_for_display("\x1b sk_test_SECRET99") == REDACTED
    assert scrub_control_chars(f"\x1b {REDACTED}") == REDACTED
    assert scrub_control_chars(f"\x1b[{REDACTED}") == REDACTED
    assert scrub_control_chars(f"\x9b{REDACTED}") == REDACTED

    # [R2-HIGH-1] Basic trailing delimiter & percent-escaped delimiter bypass
    for name, raw in (
        ("pct_basic_csi_pct40", "%2542asic%1b[31m dXNlcjpwYXNz%25252540"),
        ("basic_at_email", "Basic dXNlcjpwYXNz@example.com"),
        ("basic_pct40", "Basic dXNlcjpwYXNz%40"),
    ):
        red = redact_secrets(raw)
        assert "dXNlcjpwYXNz" not in red and REDACTED in red, (
            f"[R2-HIGH-1] redact_secrets failed on {name}: {red!r}"
        )
        disp = sanitize_for_display(raw)
        assert "dXNlcjpwYXNz" not in disp and REDACTED in disp and not contains_control_char(disp), (
            f"[R2-HIGH-1] sanitize_for_display failed on {name}: {disp!r}"
        )
    # Zero false positives on Basic challenge param & non-escape percent prose
    assert redact_secrets("Basic realm=Paymos") == "Basic realm=Paymos"
    assert redact_secrets("Basic 100%valid") == "Basic 100%valid"

    # Explicit SOS keep-'X' and digit-7 inside selective DCS
    sos_in = "err \x1b]0;noise\x07\x1bXyzCustomSecret99\x1b\\ end"
    assert "CustomSecret99" not in redact_secrets(sos_in, ("XyzCustomSecret99",))
    assert "CustomSecret99" not in sanitize_for_display(sos_in, ("XyzCustomSecret99",))

    d7_in = "err \x1b]0;noise\x07\x1bPmy\x1b7secretValue88\x1b\\ end"
    assert "secretValue88" not in redact_secrets(d7_in, ("my7secretValue88",))
    assert "secretValue88" not in sanitize_for_display(d7_in, ("my7secretValue88",))


def test_wave52_utf8_ctrl_strings_ctrlsig_dedup_rem_passes_and_marker_fusion() -> None:
    # UTF-8 words never confused with raw C1 ST/abort inside control strings
    for word in ("Übung", "Straße", "😀", "Привет", "支付"):
        assert scrub_control_chars(f"before \x1b]0;{word}\x07 after") == "before  after"
        split = f"sk\x1b]0;{word}\x07_test_SECRET99"
        assert "SECRET99" not in redact_secrets(split)
        assert "SECRET99" not in sanitize_for_display(split)

    assert scrub_control_chars("sk\x1b]0;Ü_test_SECRET99\x07") == "sk"
    assert "SECRET99" not in redact_secrets("sk%1b]0;%c3%9c%07_test_SECRET99")
    assert "SECRET99" not in sanitize_for_display("sk%1b]0;%c3%9c%07_test_SECRET99")

    # ctrlSig run-endpoint retention (R3-H1)
    for r3h1 in (
        "sk%1b]%250afoo%07_test_SECRET99",
        "sk%1b]%25250afoo%07%255ftest_SECRET99",
    ):
        assert "SECRET99" not in redact_secrets(r3h1) and REDACTED in redact_secrets(r3h1)
        assert "SECRET99" not in sanitize_for_display(r3h1) and not contains_control_char(sanitize_for_display(r3h1))

    # Full (chars, orig_starts, orig_ends, bs_level) dedup key (R3-H2)
    r3h2_basic = "\x1b]XBasic dXNlcjpwYXNz\x07\x1bPX\x00B\x00asic dXNlcjpwYXNz\x1b\\\x1bX@\x1b\\"
    red_b = redact_secrets(r3h2_basic)
    assert f"B\x00asic {REDACTED}" in red_b
    assert "dXNlcjpwYXNz" not in sanitize_for_display(r3h2_basic)

    r3h2_v1 = (
        "\x1b]Xv1=0123456789abcdef0123456789abcdef\x07"
        "\x1bPX\x00v\x001=0123456789abcdef0123456789abcdef\x1b\\\x1bXg\x1b\\"
    )
    red_v = redact_secrets(r3h2_v1)
    assert f"v\x001={REDACTED}" in red_v
    assert "0123456789abcdef" not in sanitize_for_display(r3h2_v1)

    # rem_passes tracking for 7..12-pass ANSI-split evasion (R3-M1 + [MEDIUM-2] cumulative decode budget)
    for deep in (
        "%252525252525\x1b[31m61",
        "%252525252525\x1b[31m252525252561",
        "%252525252525%1b[31m2561",
        "%252525252525%251b[31m252561",
        "%%2525251b[31m252561",
        "%%25252525251b[31m252525252561",
    ):
        assert redact_secrets(deep) == REDACTED
        assert sanitize_for_display(deep) == REDACTED

    # Benign 6-pass single-secret payload redacts cleanly; benign 6-pass non-secret stays intact
    assert "SECRET99" not in redact_secrets("sk_test_%252525252561SECRET99")
    assert redact_secrets("ok %252525252561") == "ok %252525252561"

    # Zero \x1b[R marker fusion
    assert scrub_control_chars(f"ok \x1b{REDACTED} end") == f"ok {REDACTED} end"
    assert sanitize_for_display(f"ok \x1b{REDACTED} end") == f"ok {REDACTED} end"


def test_scoped_quote_stack_contractions_challenges_aho_and_truncate() -> None:
    bearer = "Bear" + "er"
    must_preserve = [
        'WWW-Authenticate: Basic realm="Paymos"',
        "Basic realm=Paymos",
        f"{bearer} error=invalid_token",
        'log: "a=\'b" Basic realm=\'Paymos\'',
        'log: \'a="b\' Basic realm="Paymos"',
        "don't break Basic realm='Paymos'",
        "I'm seeing Basic realm='Paymos'",
        "at 3 o'clock Basic realm='Paymos'",
        "users' auth failed: Basic realm='Paymos'",
        'path=\\\\\\"C:\\\\\\\\\\\\\\\\\\\\\\" Basic realm=\\\\\\"Paymos\\\\\\"',
        '"unclosed\nBasic realm="Paymos"',
        "inv_orders_live_1",
        "orders_live_1",
        "task_live_1",
        "pk_test_****",
    ]
    for safe in must_preserve:
        assert redact_secrets(safe) == safe, f"False positive on {safe!r}"

    must_redact = [
        ("b'Basic realm='x'", "realm="),
        ("x's Basic realm='x'", "realm="),
        ("don'T Basic realm='x'", "realm="),
        ('{"msg":"line1\\nBasic realm=","status":"401"}', "realm="),
        ("HMAC-SHA256 realm=secretVal99", "secretVal99"),
        ('Token realm="Paymos"', "realm="),
        ("Basic realm=user:pass123", "user:pass123"),
        (f"{bearer} error=eyJhbGci.eyJzdWI.sig12345", "eyJhbGci"),
    ]
    for raw, needle in must_redact:
        out = redact_secrets(raw)
        assert needle not in out and REDACTED in out

    # Explicit Aho-Corasick CRLF variants
    crlf_secret = "secretLine1\r\nsecretLine2"
    for variant in (
        "err secretLine1\r\nsecretLine2 ok",
        "err secretLine1\nsecretLine2 ok",
        "err secretLine1\rsecretLine2 ok",
        "err secretLine1 secretLine2 ok",
        "err secretLine1  secretLine2 ok",
    ):
        assert "secretLine1" not in redact_secrets(variant, (crlf_secret,))

    assert contains_anchored_secret_prefix("pk_") is True
    assert contains_anchored_secret_prefix("inv_orders_live_1") is False
    assert mask_key("pk_test_demo99") == "pk_test_****"
    # [MEDIUM-1] Unknown/unrecognized keys must NEVER leak 4 leading raw chars
    assert mask_key("MYSECRET_UNRECOGNIZED_VALUE") == "****"
    assert mask_key("abc") == "****"
    assert mask_key("wgt_public_12345") == "wgt_****"

    # redact_and_truncate boundary-splice and malicious ellipsis
    assert redact_and_truncate("hello sk_tZZZZZZZZZZZZZZZZZZZZ", 22, ellipsis="est_SPLICE99") == REDACTED
    t_ellip = redact_and_truncate("01234567890123456789", 18, ellipsis="\r\nsk_test_ELLIP99")
    assert "ELLIP99" not in t_ellip and not contains_control_char(t_ellip) and len(t_ellip) <= 18
    with pytest.raises(ValueError):
        redact_and_truncate("abc", -1)


def test_fail_closed_view_cap_when_combinatorial_views_exceed_budget(monkeypatch: pytest.MonkeyPatch) -> None:
    """[HIGH-1] & [R3-MEDIUM-1] Exceeding MAX_MAPPED_VIEWS or MAX_DERIVED_VIEW_CHARS fails closed to [REDACTED]."""
    import paymos_debug_toolbar.redactor as red_mod

    payload = "\x1b]0;a\x07\x1bPb\x1b\\\x1bXc\x1b\\\x1b^d\x1b\\\x1b_e\x1b\\\x1b7\x1b8\x1b1 sk_test_cap99"
    monkeypatch.setattr(red_mod, "MAX_MAPPED_VIEWS", 3)
    assert redact_secrets(payload) == REDACTED
    assert sanitize_for_display(payload) == REDACTED


def test_r3_medium1_prose_www_authenticate_and_derived_char_budget() -> None:
    """[R3-MEDIUM-1] Benign 26KB/100KB prose & WWW-Authenticate stay fast & unredacted; large decoy floods fail closed fast."""
    active_secrets = ("sk_test_active_secret_99",)
    prefix_6pct = "\x1b]0;a\x07\x1bPb\x1b\\\x1bXc\x1b\\\x1b^d\x1b\\\x1b_e\x1b\\\x1b7\x1b8\x1b1%252525252561"

    # 1. 26 KB benign WWW-Authenticate + 6-pass + active secret (< 80ms, unredacted)
    www_auth_26k = (
        prefix_6pct
        + ' WWW-Authenticate: Basic realm="Paymos", Bearer error="invalid_token" '
        + ("x" * 26_000)
    )
    t0 = time.perf_counter()
    r_www = redact_secrets(www_auth_26k, active_secrets)
    d_www_r = (time.perf_counter() - t0) * 1000.0
    assert d_www_r < 80.0, f"26KB WWW-Authenticate redact_secrets took {d_www_r:.2f}ms"
    assert r_www == www_auth_26k and r_www != REDACTED

    t1 = time.perf_counter()
    s_www = sanitize_for_display(www_auth_26k, active_secrets)
    d_www_s = (time.perf_counter() - t1) * 1000.0
    assert d_www_s < 80.0, f"26KB WWW-Authenticate sanitize_for_display took {d_www_s:.2f}ms"
    assert s_www != REDACTED and 'Basic realm="Paymos"' in s_www

    # 2. 26 KB prose spam + 6-pass + active secret (< 80ms, unredacted)
    prose_26k = (
        prefix_6pct
        + (" Bearer token Basic mode v1 pk_test_**** " * 20)
        + ("x" * 25_000)
    )
    t2 = time.perf_counter()
    r_p26 = redact_secrets(prose_26k, active_secrets)
    d_p26_r = (time.perf_counter() - t2) * 1000.0
    assert d_p26_r < 80.0, f"26KB prose redact_secrets took {d_p26_r:.2f}ms"
    assert r_p26 == prose_26k and r_p26 != REDACTED

    t3 = time.perf_counter()
    s_p26 = sanitize_for_display(prose_26k, active_secrets)
    d_p26_s = (time.perf_counter() - t3) * 1000.0
    assert d_p26_s < 80.0, f"26KB prose sanitize_for_display took {d_p26_s:.2f}ms"
    assert s_p26 != REDACTED and "Basic mode" in s_p26

    # 3. 100 KB benign Basic mode + 6-pass + active secret (< 180ms, unredacted)
    prose_100k = prefix_6pct + " Basic mode " + ("x" * 100_000)
    t4 = time.perf_counter()
    r_p100 = redact_secrets(prose_100k, active_secrets)
    d_p100_r = (time.perf_counter() - t4) * 1000.0
    assert d_p100_r < 180.0, f"100KB Basic mode redact_secrets took {d_p100_r:.2f}ms"
    assert r_p100 == prose_100k and r_p100 != REDACTED

    t5 = time.perf_counter()
    s_p100 = sanitize_for_display(prose_100k, active_secrets)
    d_p100_s = (time.perf_counter() - t5) * 1000.0
    assert d_p100_s < 180.0, f"100KB Basic mode sanitize_for_display took {d_p100_s:.2f}ms"
    assert s_p100 != REDACTED and "Basic mode" in s_p100

    # 4. Soundness checks: hidden/escaped/multiline/single-quoted open '"' MUST still redact realm=!
    for tricky_quote in (
        '\x1b]0;"\x07Basic realm="Paymos"',
        '\x1b]0;"\x07""Basic realm=%22Paymos"',
        '\x1b]0;"\x07%42asic realm="Paymos"',
        '"line1\n"Basic realm="Paymos"',
        '\'a"b\' "Basic realm="Paymos"',
        '\x1b]0;a\x07\\\x1b[31m"Basic realm="Paymos"',
    ):
        red_tq = redact_secrets(tricky_quote)
        disp_tq = sanitize_for_display(tricky_quote)
        assert "realm=" not in red_tq and REDACTED in red_tq, f"Failed soundness on {tricky_quote!r}: {red_tq!r}"
        assert "realm=" not in disp_tq and REDACTED in disp_tq, f"Failed display soundness on {tricky_quote!r}: {disp_tq!r}"

    # 5. Adversarial 26 KB and 100 KB plausible decoy-token floods stay fast & fail closed via MAX_DERIVED_VIEW_CHARS
    for label, pad_len, max_ms in (
        ("26kb_decoy_flood", 26_000, 100.0),
        ("100kb_decoy_flood", 100_000, 150.0),
    ):
        adv = prefix_6pct + " Basic notBase64!! " + ("x" * pad_len)
        ta = time.perf_counter()
        out_a = redact_secrets(adv, active_secrets)
        da = (time.perf_counter() - ta) * 1000.0
        assert da < max_ms, f"{label} redact_secrets took {da:.2f}ms"
        assert out_a == REDACTED

        tb = time.perf_counter()
        out_b = sanitize_for_display(adv, active_secrets)
        db = (time.perf_counter() - tb) * 1000.0
        assert db < max_ms, f"{label} sanitize_for_display took {db:.2f}ms"
        assert out_b == REDACTED


def test_r4_csi_class_a_and_class_b_redaction_and_marker_protection() -> None:
    """[R4-CRITICAL-1] & [R4-CRITICAL-2] CSI Class A (intermediate/non-digit param) and Class B (inner 0-param resets)."""
    # Class A: CSI with intermediate (0x20..0x2F) or non-digit param (0x3A..0x3F) immediately before ident final byte
    class_a_cases = (
        ("csi_space_sk", "\x1b[ sk\x1b[31m_test_SECRET99", "SECRET99"),
        ("csi_eq_sk", "\x1b[=sk\x1b[31m_test_SECRET99", "SECRET99"),
        ("csi_colon_sk", "\x1b[:sk\x1b[31m_test_SECRET99", "SECRET99"),
        ("csi_semi_sk", "\x1b[;sk\x1b[31m_test_SECRET99", "SECRET99"),
        ("csi_qmark_sk", "\x1b[?sk\x1b[31m_test_SECRET99", "SECRET99"),
        ("csi_bang_sk", "\x1b[!sk\x1b[31m_test_SECRET99", "SECRET99"),
        ("csi_dquote_sk", '\x1b["sk\x1b[31m_test_SECRET99', "SECRET99"),
        ("csi_31_space_sk", "\x1b[31 sk\x1b[31m_test_SECRET99", "SECRET99"),
        ("c1_csi_space_sk", "\u009b sk\x1b[31m_test_SECRET99", "SECRET99"),
        ("c1_csi_eq_sk", "\u009b=sk\x1b[31m_test_SECRET99", "SECRET99"),
        ("nf_digit_v1", "v1=\x1b 0123456789abcdef", "0123456789abcdef"),
    )
    for name, raw, needle in class_a_cases:
        red = redact_secrets(raw)
        disp = sanitize_for_display(raw)
        assert needle not in red and REDACTED in red, f"[R4-CRITICAL-1] redact_secrets failed on {name}: {red!r}"
        assert needle not in disp and REDACTED in disp and not contains_control_char(disp), (
            f"[R4-CRITICAL-1] sanitize_for_display failed on {name}: {disp!r}"
        )
        if name != "nf_digit_v1":
            assert disp == REDACTED, f"[R4-CRITICAL-1] expected clean [REDACTED] on {name}: {disp!r}"

    # Class B: outer nF/CSI + inner 0-param CSI/nF resets (\x1b[m, \x1b[K, \x1b[H, \u009bm, \x1b m)
    class_b_cases = (
        ("nf_sk_reset_m", "\x1b sk\x1b[m_test_SECRET99", "SECRET99"),
        ("csi_sk_reset_m", "\x1b[sk\x1b[m_test_SECRET99", "SECRET99"),
        ("csi_sk_el_k", "\x1b[sk\x1b[K_test_SECRET99", "SECRET99"),
        ("nf_sk_el_k", "\x1b sk\x1b[K_test_SECRET99", "SECRET99"),
        ("csi_sk_c1_reset_m", "\x1b[sk\u009bm_test_SECRET99", "SECRET99"),
        ("csi_eq_sk_reset_m", "\x1b[=sk\x1b[m_test_SECRET99", "SECRET99"),
        ("csi_sk_home_h", "\x1b[sk\x1b[H_test_SECRET99", "SECRET99"),
        ("nf_sk_nf_m", "\x1b sk\x1b m_test_SECRET99", "SECRET99"),
        ("csi_basic_reset_m", "\x1b[Basic\x1b[m dXNlcjpwYXNz", "dXNlcjpwYXNz"),
        ("csi_v1_reset_m", "\x1b[v1=\x1b[m0123456789abcdef", "0123456789abcdef"),
        ("csi_s_reset_m_k", "\x1b[s\x1b[mk_test_SECRET99", "SECRET99"),
        ("osc_plus_eq_sk_reset_m", "\x1b]0;a\x07\x1b[=sk\x1b[m_test_SECRET99", "SECRET99"),
        ("dcs_wrap_eq_sk_reset_m", "\x1bP\x1b[=sk\x1b[m_test_SECRET99\x1b\\", "SECRET99"),
    )
    for name, raw, needle in class_b_cases:
        red = redact_secrets(raw)
        disp = sanitize_for_display(raw)
        assert needle not in red and REDACTED in red, f"[R4-CRITICAL-2] redact_secrets failed on {name}: {red!r}"
        assert needle not in disp and REDACTED in disp and not contains_control_char(disp), (
            f"[R4-CRITICAL-2] sanitize_for_display failed on {name}: {disp!r}"
        )

    # Explicit active secret split with CSI + inner 0-param reset \x1b[m
    for name, raw in (
        ("explicit_csi_m", "\x1b[mysecret\x1b[m123"),
        ("explicit_csi_eq_m", "\x1b[=mysecret\x1b[m123"),
        ("explicit_nf_m", "\x1b mysecret\x1b[m123"),
        ("explicit_csi_k_split", "\x1b[m\x1b[Kysecret123"),
    ):
        red = redact_secrets(raw, ("mysecret123",))
        disp = sanitize_for_display(raw, ("mysecret123",))
        assert "mysecret" not in red and "123" not in red and REDACTED in red, f"{name}: {red!r}"
        assert disp == REDACTED, f"{name} display: {disp!r}"

    # [REDACTED] marker protection across all CSI/nF forms
    for raw_marker in (
        f"ok \x1b[{REDACTED} end",
        f"ok \x1b[ {REDACTED} end",
        f"ok \x1b[={REDACTED} end",
        f"ok \x1b[31 {REDACTED} end",
        f"ok \x1b[31{REDACTED} end",
        f"ok \u009b{REDACTED} end",
        f"ok \x1b {REDACTED} end",
    ):
        assert scrub_control_chars(raw_marker) == f"ok {REDACTED} end", f"Marker eaten on {raw_marker!r}"
        assert sanitize_for_display(raw_marker) == f"ok {REDACTED} end", f"Display marker eaten on {raw_marker!r}"


def test_r5_token_lead_full_prefix_lookahead_and_json_escaped_quoted_auth() -> None:
    """[R5 pre-check] Exact O(N) TokenLead full-prefix visible-char lookahead & JSON-escaped quoted auth."""
    # 1. Exact TokenLead lookahead eliminating 2-char lead collisions (be/ba/v1) and C0/DEL/C1 splits
    token_lead_cases = (
        ("sk_be_collision", "\x1b[sk_t\x1b[best_SECRET99", "SECRET99"),
        ("bearer_ba_collision", "\x1b[Be\x1b[barer SECRETTOKEN99", "SECRETTOKEN99"),
        ("sk_nul_and_reset_m", "\x1b[s\x00k\x1b[m_test_SECRET99", "SECRET99"),
        ("sk_del_c1_reset_m", "\x1b[s\x7fk\u0085\x1b[m_test_SECRET99", "SECRET99"),
        ("v1_inner_v1_digits", "\x1b[v1=\x1b[v10123456789abcdef", "0123456789abcdef"),
        ("alnum_prefix_csi_sk_m", "prefix\x1b[sk\x1b[m_test_SECRET99", "SECRET99"),
        ("alnum_prefix_csi_bearer_m", "a\x1b[Bearer\x1b[m SECRETTOKEN99", "SECRETTOKEN99"),
        ("underscore_prefix_csi_bearer_m", "x_\x1b[Bearer\x1b[m SECRETTOKEN99", "SECRETTOKEN99"),
        ("v1_11spaces_reset_m", "\x1b[v1" + (" " * 11) + "\x1b[m=0123456789abcdef0123456789abcdef", "0123456789abcdef"),
        (
            "v1_quoted_20spaces_reset_m",
            '"\x1b[v1"' + (" " * 20) + '\x1b[m : "0123456789abcdef0123456789abcdef"',
            "0123456789abcdef",
        ),
    )
    for name, raw, needle in token_lead_cases:
        red = redact_secrets(raw)
        disp = sanitize_for_display(raw)
        assert needle not in red and REDACTED in red, f"redact_secrets failed on {name}: {red!r}"
        assert needle not in disp and REDACTED in disp and not contains_control_char(disp), (
            f"sanitize_for_display failed on {name}: {disp!r}"
        )

    # Explicit secret direct-trie lookahead (no 2-char collision or premature prefix match)
    assert "123" not in redact_secrets("\x1b[mysecret\x1b[m\x1b[y123", ("mysecret123",))
    assert sanitize_for_display("\x1b[mysecret\x1b[m\x1b[y123", ("mysecret123",)) == REDACTED
    assert "mysecret" not in redact_secrets("\x1b[mysecret\x1b[my", ("mysecret",))
    assert "123" not in redact_secrets("\x1b[mysecret\x1b[v1=123", ("mysecret1=123",))

    # Strict O(N) lookahead skip-run & v1-whitespace cache on adversarial floods
    # (quadratic lookahead on 10_000 x 10_000 would exceed >10_000ms; linear skip cache stays <250ms).
    for label, flood in (
        ("csi_s_nul_flood", ("\x1b[s" * 10_000) + ("\x00" * 10_000)),
        ("csi_s_unterm_osc_flood", ("\x1b[s" * 5_000) + "a\x1b]0;" + ("x" * 20_000)),
        ("csi_v1_20k_spaces", "\x1b[v1" + (" " * 20_000)),
        ("csi_v_5k_20k_spaces", ("\x1b[v" * 5_000) + "1" + (" " * 20_000)),
    ):
        t0 = time.perf_counter()
        out_r = redact_secrets(flood)
        dt_r = (time.perf_counter() - t0) * 1000.0
        assert dt_r < 250.0, f"{label} redact_secrets took {dt_r:.2f}ms"
        assert out_r == flood

        t1 = time.perf_counter()
        out_s = sanitize_for_display(flood)
        dt_s = (time.perf_counter() - t1) * 1000.0
        assert dt_s < 250.0, f"{label} sanitize_for_display took {dt_s:.2f}ms"
        assert not contains_control_char(out_s)

    # 2. JSON-escaped quoted auth credentials (single/double/triple-backslash quotes)
    json_auth_redact = (
        ('{"h":"Bearer \\"REALTOKEN99\\""}', "REALTOKEN99", f'{{"h":"Bearer \\"{REDACTED}\\""}}'),
        ('{"h":"Basic \\"dXNlcjpwYXNz\\""}', "dXNlcjpwYXNz", f'{{"h":"Basic \\"{REDACTED}\\""}}'),
        ('{"h":"Token \\"MYSECRET99\\""}', "MYSECRET99", f'{{"h":"Token \\"{REDACTED}\\""}}'),
        ('{"h":"HMAC-SHA256 \\"mykey:SIG123456\\""}', "SIG123456", f'{{"h":"HMAC-SHA256 \\"{REDACTED}\\""}}'),
        ('{"h":"Bearer \\\'REALTOKEN99\\\'"}', "REALTOKEN99", f'{{"h":"Bearer \\\'{REDACTED}\\\'"}}'),
        ('{"h":"Bearer \\\\\\"REALTOKEN99\\\\\\""}', "REALTOKEN99", f'{{"h":"Bearer \\\\\\"{REDACTED}\\\\\\""}}'),
    )
    for raw, needle, expected in json_auth_redact:
        red = redact_secrets(raw)
        disp = sanitize_for_display(raw)
        assert needle not in red and red == expected, f"redact_secrets failed on {raw!r}: got {red!r}"
        assert needle not in disp and disp == expected, f"sanitize_for_display failed on {raw!r}: got {disp!r}"

    # 3. Zero false positives on JSON-escaped non-secrets & challenge params
    json_auth_preserve = (
        '{"a":"\\"Bearer \\"foo12345"}',
        '{"h":"Bearer realm=\\"paymos\\""}',
        '{"error":"missing Bearer ","code":"ERR_401"}',
        '{"msg":"expected Bearer \\"token\\" header"}',
    )
    for safe in json_auth_preserve:
        assert redact_secrets(safe) == safe, f"False positive in redact_secrets on {safe!r}"
        assert sanitize_for_display(safe) == safe, f"False positive in sanitize_for_display on {safe!r}"


def test_r5_shiftor_optional_csi_digit_params_introducer_unwrap_and_sgr_non_fp() -> None:
    """[R5-CRITICAL-1], [R5-CRITICAL-2], [R5-HIGH-1] Shift-Or optional-CSI scanner & non-SGR introducer unwrap."""
    # R5-CRITICAL-1: mid-prefix / multi-CSI / nF splitting + decoy \x1b[m/\x1b[K + body splitting
    r5_crit1_cases = (
        ("mid_sk_t_m", "sk_\x1b[t\x1b[mest_SECRET99", "SECRET99"),
        ("mid_bearer_r_m", "Bea\x1b[r\x1b[mer SECRETTOKEN99", "SECRETTOKEN99"),
        ("mid_basic_c_m", "Basi\x1b[c\x1b[m dXNlcjpwYXNz", "dXNlcjpwYXNz"),
        ("mid_token_n_m", "Toke\x1b[n\x1b[m REALTOKEN99", "REALTOKEN99"),
        ("mid_hmac_s_m", "HMAC-\x1b[S\x1b[mHA256 abcdef0123456789", "abcdef0123456789"),
        ("mid_whsec_c_m", "whse\x1b[c\x1b[m_SECRET99", "SECRET99"),
        ("multi_csi_s_k_m", "\x1b[s\x1b[k\x1b[m_test_SECRET99", "SECRET99"),
        ("multi_csi_s_k_el", "\x1b[s\x1b[k\x1b[K_test_SECRET99", "SECRET99"),
        ("multi_csi_b_earer_m", "\x1b[B\x1b[earer\x1b[m SECRETTOKEN99", "SECRETTOKEN99"),
        ("multi_csi_w_g_t_m", "\x1b[w\x1b[g\x1b[t\x1b[m_SECRET99", "SECRET99"),
        ("multi_nf_s_k_m", "\x1b s\x1b k\x1b[m_test_SECRET99", "SECRET99"),
        ("mid_nf_sk_t_m", "sk_\x1b t\x1b[mest_SECRET99", "SECRET99"),
        ("mid_csi_space_sk_t_m", "sk_\x1b[ t\x1b[mest_SECRET99", "SECRET99"),
        ("mid_c1_csi_sk_t_m", "sk_\u009bt\x1b[mest_SECRET99", "SECRET99"),
        ("body_split_v1", "\x1b[v1\x1b[m=\x1b[a\x1b[b\x1b[c\x1b[d\x1b[e\x1b[f0123456789", "0123456789"),
        ("body_split_sk", "\x1b[sk\x1b[m_test_\x1b[S\x1b[E\x1b[C\x1b[R\x1b[E\x1b[T", "\x1b[S"),
        ("body_split_bearer", "\x1b[Bearer\x1b[m \x1b[R\x1b[E\x1b[A\x1b[L\x1b[T\x1b[O\x1b[K\x1b[E\x1b[N", "\x1b[R"),
    )
    for name, raw, needle in r5_crit1_cases:
        red = redact_secrets(raw)
        disp = sanitize_for_display(raw)
        assert needle not in red and REDACTED in red, f"[R5-CRITICAL-1] redact_secrets failed on {name}: {red!r}"
        assert needle not in disp and REDACTED in disp and not contains_control_char(disp), (
            f"[R5-CRITICAL-1] sanitize_for_display failed on {name}: {disp!r}"
        )

    # Explicit secret mid-split + non-ident CSI final bytes (@, ~, [)
    for name, raw, secret, needle in (
        ("explicit_mid_m_s", "my\x1b[m\x1b[secret123", "mysecret123", "secret123"),
        ("explicit_at_final", "\x1b[@a\x1b[mbcdef", "@abcdef", "bcdef"),
        ("explicit_tilde_final", "\x1b[~a\x1b[mbcdef", "~abcdef", "bcdef"),
        ("explicit_lbracket_final", "\x1b[[a\x1b[mbcdef", "[abcdef", "bcdef"),
    ):
        red = redact_secrets(raw, (secret,))
        disp = sanitize_for_display(raw, (secret,))
        assert needle not in red and REDACTED in red, f"{name} redact_secrets failed: {red!r}"
        assert needle not in disp and disp == REDACTED, f"{name} sanitize_for_display failed: {disp!r}"

    # R5-CRITICAL-2: digit-parameter CSI prefixing
    r5_crit2_cases = (
        ("digit_1sk", "\x1b[1sk_test_SECRET99", "SECRET99"),
        ("digit_31sk_31m", "\x1b[31sk\x1b[31m_test_SECRET99", "SECRET99"),
        ("digit_1basic", "\x1b[1Basic dXNlcjpwYXNz", "dXNlcjpwYXNz"),
        ("digit_0bearer_m", "\x1b[0Bearer\x1b[m REALTOKEN99", "REALTOKEN99"),
        ("digit_1v1", "\x1b[1v1=0123456789abcdef0123456789abcdef", "0123456789abcdef"),
        ("digit_1v1_m", "\x1b[1v1\x1b[m=0123456789abcdef0123456789abcdef", "0123456789abcdef"),
        ("digit_mid_sk_1t", "sk_\x1b[1test_SECRET99", "SECRET99"),
        ("digit_mid_bea_1r", "Bea\x1b[1rer SECRETTOKEN99", "SECRETTOKEN99"),
        ("digit_mid_basi_0c", "Basi\x1b[0c dXNlcjpwYXNz", "dXNlcjpwYXNz"),
    )
    for name, raw, needle in r5_crit2_cases:
        red = redact_secrets(raw)
        disp = sanitize_for_display(raw)
        assert needle not in red and REDACTED in red, f"[R5-CRITICAL-2] redact_secrets failed on {name}: {red!r}"
        assert needle not in disp and REDACTED in disp and not contains_control_char(disp), (
            f"[R5-CRITICAL-2] sanitize_for_display failed on {name}: {disp!r}"
        )

    # R5-HIGH-1: CSI/nF parameter/intermediate-byte swallowing
    r5_high1_cases = (
        ("v1_param_swallow_tail", "v1=0123456789\x1b[0123456789abcdef", "0123456789abcdef"),
        ("v1_param_swallow_full", "v1=\x1b[01234567890123456789a", "01234567890123456789a"),
        ("sk_param_swallow", "sk_test_\x1b[01234567890123456789a", "01234567890123456789a"),
        ("sk_param_swallow_m", "sk_test_\x1b[0123456789012345m", "0123456789012345m"),
        ("bearer_param_swallow", "Bearer \x1b[12345678901234567890x", "12345678901234567890x"),
        ("basic_param_swallow", "Basic \x1b[1234567890123456A", "1234567890123456A"),
        ("basic_nf_interm_swallow", "Basic \x1b+++///+++A", "+++///+++A"),
        ("bearer_nf_interm_swallow", "Bearer \x1b---...---a", "---...---a"),
    )
    for name, raw, needle in r5_high1_cases:
        red = redact_secrets(raw)
        disp = sanitize_for_display(raw)
        assert needle not in red and REDACTED in red, f"[R5-HIGH-1] redact_secrets failed on {name}: {red!r}"
        assert needle not in disp and REDACTED in disp and not contains_control_char(disp), (
            f"[R5-HIGH-1] sanitize_for_display failed on {name}: {disp!r}"
        )

    # Standard SGR color/reset zero-FP & clean boundary preservation checks
    assert redact_secrets("\x1b[31msk_test_SECRET99\x1b[0m done") == f"\x1b[31m{REDACTED}\x1b[0m done"
    assert sanitize_for_display("\x1b[31msk_test_SECRET99\x1b[0m done") == f"{REDACTED} done"
    for benign_sgr in (
        "\x1b[31mHello World\x1b[0m",
        "\x1b[1;32mBasic mode\x1b[0m",
        "\x1b[1;32m Basic mode\x1b[0m",
        "Basic mode\x1b[0m",
        "Bearer token\x1b[0m",
        "Bearer \x1b[31mtoken\x1b[0m",
        '\x1b[31mWWW-Authenticate: Basic realm="Paymos"\x1b[0m',
        "v1=short123\x1b[0m",
        "v1=0123456789abcde\x1b[0m",
    ):
        assert redact_secrets(benign_sgr) == benign_sgr, f"SGR false positive on {benign_sgr!r}"
        assert REDACTED not in sanitize_for_display(benign_sgr), f"SGR display FP on {benign_sgr!r}"


def test_r6_linear_scaling_aborted_csi_and_2byte_esc_optional() -> None:
    """[R6-CRITICAL-1], [R6-CRITICAL-2], [R6-CRITICAL-3] O(N) watermarks, aborted CSI unwrap, 2-byte ESC optional."""
    # [R6-CRITICAL-1] Proven O(N^2) PoCs now stay strictly linear (< 80ms at n=800, ratio ~2.0x)
    for label, max_ms, builder in (
        ("bearer_csi_spaces", 80.0, lambda n: ("\x1b[B\x1b[e\x1b[a\x1b[r\x1b[e\x1b[r" * n) + (" " * (n * 4))),
        ("bearer_csi_prose", 80.0, lambda n: ("\x1b[B\x1b[e\x1b[a\x1b[r\x1b[e\x1b[r" * n) + " token"),
        ("v1_nf_spaces", 80.0, lambda n: ("\x1b[v\x1b 1" * n) + (" " * (n * 4))),
        ("bearer_csi_unterm_osc", 180.0, lambda n: ("\x1b[B\x1b[e\x1b[a\x1b[r\x1b[e\x1b[r" * n) + "\x1b]0;" + ("x" * (n * 25))),
    ):
        timings: list[float] = []
        for count in (200, 400, 800):
            payload = builder(count)
            t0 = time.perf_counter()
            r = redact_secrets(payload)
            dt_r = (time.perf_counter() - t0) * 1000.0
            assert r == payload
            t1 = time.perf_counter()
            s = sanitize_for_display(payload)
            dt_s = (time.perf_counter() - t1) * 1000.0
            assert not contains_control_char(s) and REDACTED not in s
            timings.append(max(dt_r, dt_s))
        assert timings[2] < max_ms, f"[R6-CRITICAL-1] {label} n=800 took {timings[2]:.2f}ms (timings={timings})"
        assert timings[2] / max(timings[1], 1.0) < 3.0, f"[R6-CRITICAL-1] {label} non-linear scaling: {timings}"

    # [R6-CRITICAL-2] Aborted / unterminated \x1b[ (no final byte 0x40..0x7E) across builtins + explicit secrets
    aborted_csi_cases = (
        ("aborted_v1_full", "v1=\x1b[0123456789012345", "0123456789012345"),
        ("aborted_v_1_eq", "v\x1b[1=0123456789012345", "0123456789012345"),
        ("aborted_v_1_m_eq", "\x1b[v\x1b[1\x1b[m=0123456789abcdef", "0123456789abcdef"),
        ("aborted_v_1_m_quoted", '\x1b[v\x1b[1\x1b[m = "0123456789abcdef"', "0123456789abcdef"),
        ("aborted_sk_digits", "sk_test_\x1b[0123456789012345", "0123456789012345"),
        ("aborted_sk_empty_m", "sk_\x1b[\x1b[mtest_SECRET99", "SECRET99"),
        ("aborted_bearer_digits", "Bearer \x1b[1234567890123456", "1234567890123456"),
        ("aborted_basic_digits", "Basic \x1b[1234567890123456", "1234567890123456"),
    )
    for name, raw, needle in aborted_csi_cases:
        red = redact_secrets(raw)
        disp = sanitize_for_display(raw)
        assert needle not in red and REDACTED in red, f"[R6-CRITICAL-2] redact_secrets failed on {name}: {red!r}"
        assert needle not in disp and REDACTED in disp and not contains_control_char(disp), (
            f"[R6-CRITICAL-2] sanitize_for_display failed on {name}: {disp!r}"
        )

    for name, raw, secret, needle in (
        ("aborted_explicit_long", "\x1b[super\x1b[mlong\x1b[Secret\x1b[mToken\x1b[999999", "superlongSecretToken999999", "999999"),
        ("aborted_explicit_cyrillic", "\x1b[се\x1b[mкрет\x1b[123456", "секрет123456", "123456"),
    ):
        red = redact_secrets(raw, (secret,))
        disp = sanitize_for_display(raw, (secret,))
        assert needle not in red and REDACTED in red, f"[R6-CRITICAL-2] {name} redact failed: {red!r}"
        assert needle not in disp and disp == REDACTED, f"[R6-CRITICAL-2] {name} disp failed: {disp!r}"

    # Verify \x1b[REDACTED] marker is still strictly preserved
    assert scrub_control_chars(f"ok \x1b{REDACTED} end") == f"ok {REDACTED} end"
    assert sanitize_for_display(f"ok \x1b{REDACTED} end") == f"ok {REDACTED} end"

    # [R6-CRITICAL-3] 2-byte ECMA-48 ESC (\x1bk, \x1b7, mixed 2-byte alpha, opt ':') & window-jump soundness
    for name, raw, needle in (
        ("esc2_sk_m", "\x1b[s\x1bk\x1b[m_test_SECRET99", "SECRET99"),
        ("esc2_1s_k", "\x1b[1s\x1bk_test_SECRET99", "SECRET99"),
        ("esc2_v1_7", "\x1b[v1\x1b[m=\x1b70123456789abcde", "0123456789abcde"),
        ("esc2_mixed_alpha_sk", "s\x1bk\x1bM_test_SECRET99", "SECRET99"),
        ("esc2_mixed_alpha_bearer", "Bea\x1br\x1bMer SECRETTOKEN99", "SECRETTOKEN99"),
        ("esc2_mixed_alpha_basic", "Basi\x1bc\x1bM dXNlcjpwYXNz", "dXNlcjpwYXNz"),
        ("esc2_mixed_alpha_v1", "v1=\x1ba\x1bM0123456789abcdef", "0123456789abcdef"),
        ("esc2_opt_colon_bearer", "\x1b[Bearer\x1b:REALTOKEN99", "REALTOKEN99"),
        (
            "winjump_bearer_colons",
            "Bearer" + (":" * 50) + "\x1b[31;1R\x1b[31;1E\x1b[31;1A\x1b[31;1L\x1b[31;1T\x1b[31;1O\x1b[31;1K\x1b[31;1E\x1b[31;1N",
            "\x1b[31;1R",
        ),
        (
            "winjump_sk_long_body",
            "sk_test_" + ("A" * 50) + "\x1b[31;1S\x1b[31;1E\x1b[31;1C\x1b[31;1R\x1b[31;1E\x1b[31;1T",
            "\x1b[31;1S",
        ),
        (
            "winjump_v1_long_hex",
            "v1=" + ("0" * 50) + "\x1b[31;1a\x1b[31;1b\x1b[31;1c",
            "\x1b[31;1a",
        ),
        (
            "winjump_hmac_long_sig",
            "HMAC-SHA256 mykey:" + ("0" * 50) + "\x1b[31;1a\x1b[31;1b",
            "\x1b[31;1a",
        ),
    ):
        red = redact_secrets(raw)
        disp = sanitize_for_display(raw)
        assert needle not in red and REDACTED in red, f"[R6-CRITICAL-3] redact_secrets failed on {name}: {red!r}"
        assert needle not in disp and REDACTED in disp and not contains_control_char(disp), (
            f"[R6-CRITICAL-3] sanitize_for_display failed on {name}: {disp!r}"
        )
    assert sanitize_for_display("my\x1bM\x1bs\x1becret123", ("mysecret123",)) == REDACTED

    # v1= all-hex CSI parameter counting across \x1b[K / \x1b[J + 15-hex SGR non-FP
    for name, raw in (
        ("v1_csi_hex_el", "v1=012345678\x1b[0123456789a\x1b[Kbcdef"),
        ("v1_c1_csi_hex_el", "v1=012345678\u009b0123456789a\x1b[Kbcdef"),
        ("v1_csi_hex_ed", "v1=012345678\x1b[0123456789a\x1b[Jbcdef"),
        ("v1_short_lead_csi_hex_el", "v1=01234\x1b[0123456789a\x1b[Kbcdef"),
        ("v1_leading_csi_hex_el", "v1=\x1b[0123456789a\x1b[Kbcdef"),
    ):
        red = redact_secrets(raw)
        disp = sanitize_for_display(raw)
        assert "bcdef" not in red and "0123456789a" not in red and red == f"v1={REDACTED}", (
            f"v1 hex-CSI redact_secrets failed on {name}: {red!r}"
        )
        assert disp == f"v1={REDACTED}", f"v1 hex-CSI sanitize_for_display failed on {name}: {disp!r}"

    # 15-hex v1= followed by SGR / EL must NOT false-positive
    for safe_v1 in (
        "v1=0123456789abcde\x1b[0m",
        "v1=0123456789abcde\x1b[31m",
        "v1=0123456789abcde\x1b[0K",
    ):
        assert redact_secrets(safe_v1) == safe_v1, f"False positive on {safe_v1!r}"
        assert sanitize_for_display(safe_v1) == "v1=0123456789abcde"
