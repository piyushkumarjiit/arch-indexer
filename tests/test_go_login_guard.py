# SPDX-License-Identifier: FSL-1.1-ALv2
"""Tests for Go gin result-checking login guards (open traps first, then proven shapes)."""

from __future__ import annotations

import contextlib
import io
from pathlib import Path

import pytest

from arch_indexer.core.auth_status import (
    AUTH_STATUS_NOT_DETERMINED,
    AUTH_STATUS_PROTECTED,
)
from arch_indexer.core.store import IndexStore
from arch_indexer.indexer import run_index
from arch_indexer.plugins.go_login_guard import find_gin_guards
from arch_indexer.plugins.go_plugin import (
    GoPlugin,
    _default_pkg_ident,
    _get_node_text,
    _receiver_type_name,
)
from arch_indexer.query import query_entrypoints

_PLUGIN = GoPlugin()

_H = (
    "package m\n"
    "import (\n"
    '\t"errors"\n'
    '\t"log"\n'
    '\t"net/http"\n'
    '\t"strings"\n'
    '\t"github.com/gin-gonic/gin"\n'
    '\t"github.com/golang-jwt/jwt/v5"\n'
    ")\n"
)
_KEY = "func(k *jwt.Token) (interface{}, error) { return []byte(secret), nil }"


def _check(key: str = _KEY, name: str = "Check") -> str:
    """A real verifier, so that an open case is open for its own reason only."""
    return (
        f"func {name}(t string) (int, error) {{\n"
        f"\t_, err := jwt.Parse(t, {key})\n"
        "\tif err != nil { return 0, err }\n"
        "\treturn 1, nil\n"
        "}\n"
    )


_V = _check()
_VERIFY = _check(name="verify")
_UID = (
    "func uid(c *gin.Context) int {\n"
    '\tt := c.GetHeader("Authorization")\n'
    '\tif t == "" { return 0 }\n'
    "\tu, err := Check(t)\n"
    "\tif err != nil { return 0 }\n"
    "\treturn u\n"
    "}\n"
)
_NO = "c.JSON(http.StatusUnauthorized, nil)\nc.Abort()\nreturn\n"


def _g(body: str) -> str:
    return "func G(c *gin.Context) {\n" + body + "\n}\n"


def _index_gin_guard(tmp_path: Path, name: str, files: dict[str, str]) -> dict[str, str]:
    repo = tmp_path / name
    cache = tmp_path / f"cache_{name}"
    for rel, content in files.items():
        target = repo / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        run_index(repo, cache_dir=cache, offline=True)
    store = IndexStore.from_repo(repo, cache_dir_override=cache)
    try:
        eps, _ = query_entrypoints(store.conn, kind="http")
    finally:
        store.close()
    return {ep["route_or_trigger"]: ep["login_status"] for ep in eps}


def _wrap_gin_route(code: str, extra_imports: str = "") -> dict[str, str]:
    return {
        "go.mod": "module example.com/app\n\ngo 1.22\n",
        "main.go": (
            "package main\n"
            "import (\n"
            '\t"errors"\n'
            '\t"log"\n'
            '\t"net/http"\n'
            '\t"strings"\n'
            '\t"github.com/gin-gonic/gin"\n'
            '\t"github.com/golang-jwt/jwt/v5"\n'
            f"{extra_imports}"
            ")\n"
            f"{code}\n"
            "func handler(c *gin.Context) {}\n"
            "func main() {\n"
            "\tr := gin.Default()\n"
            '\tr.GET("/x", G, handler)\n'
            "}\n"
        ),
    }


# ---------------------------------------------------------------------------
# Open cases from design section 6 (PR 1): none may come out protected.
# ---------------------------------------------------------------------------
_DESIGN_OPEN_CASES: dict[str, tuple[str, str]] = {
    "01_session_auth_always_continues": (
        _V + _UID + _g('u := uid(c)\nif u != 0 {\nc.Set("userId", u)\n}\nc.Next()'),
        "",
    ),
    "02_redirect_no_abort": (
        _V
        + _UID
        + _g(
            'u := uid(c)\nif u == 0 {\nc.Redirect(http.StatusFound, "/login")\nreturn\n}\nc.Next()'
        ),
        "",
    ),
    "03_feature_flag_enabled": (
        "var enabled = false\n"
        + _V
        + _UID
        + _g(
            "if !enabled {\nc.Next()\nreturn\n}\n"
            "u := uid(c)\n"
            "if u == 0 && enabled {\n" + _NO + "}\nc.Next()"
        ),
        "",
    ),
    "04_allowlist_calls_next_first": (
        _V
        + _UID
        + _g(
            'if c.Request.URL.Path == "/health" {\nc.Next()\nreturn\n}\n'
            "u := uid(c)\nif u == 0 {\n" + _NO + "}\nc.Next()"
        ),
        "",
    ),
    "05_helper_returns_guest_for_empty": (
        _V + "func uidGuest(c *gin.Context) int {\n"
        '\tt := c.GetHeader("Authorization")\n'
        '\tif t == "" { return 1 }\n'
        "\tu, err := Check(t)\n"
        "\tif err != nil { return 0 }\n"
        "\treturn u\n}\n" + _g("u := uidGuest(c)\nif u == 0 {\n" + _NO + "}\nc.Next()"),
        "",
    ),
    "06_helper_uses_client_ip": (
        _V + "func uidIP(c *gin.Context) int {\n"
        "\tip := c.ClientIP()\n"
        '\tif ip == "" { return 0 }\n'
        "\tu, err := Check(ip)\n"
        "\tif err != nil { return 0 }\n"
        "\treturn u\n}\n" + _g("u := uidIP(c)\nif u == 0 {\n" + _NO + "}\nc.Next()"),
        "",
    ),
    "07a_check_no_error": (
        "func CheckNoErr(t string) int { return 1 }\n"
        + _g(
            't := c.GetHeader("Authorization")\n'
            'if t == "" {\n' + _NO + "}\n"
            "u := CheckNoErr(t)\n"
            "if u == 0 {\n" + _NO + "}\nc.Next()"
        ),
        "",
    ),
    "07b_check_returns_zero_nil_on_fail": (
        _VERIFY + "func CheckNilOnFail(t string) (int, error) {\n"
        "\tu, err := verify(t)\n"
        "\tif err != nil { return 0, nil }\n"
        "\treturn u, nil\n}\n"
        + _g(
            't := c.GetHeader("Authorization")\n'
            'if t == "" {\n' + _NO + "}\n"
            "_, err := CheckNilOnFail(t)\n"
            "if err != nil {\n" + _NO + "}\nc.Next()"
        ),
        "",
    ),
    "08_check_accepts_empty_no_empty_test": (
        _VERIFY + "func Check(t string) (int, error) {\n"
        '\tif t == "" { return 1, nil }\n'
        "\tu, err := verify(t)\n"
        "\treturn u, err\n}\n"
        + _g(
            't := c.GetHeader("Authorization")\n_, err := Check(t)\nif err != nil {\n'
            + _NO
            + "}\nc.Next()"
        ),
        "",
    ),
    "09_error_not_refused": (
        _V
        + _g(
            't := c.GetHeader("Authorization")\n'
            'if t == "" {\n' + _NO + "}\n"
            'u, err := Check(t)\nif err == nil {\nc.Set("userId", u)\n}\nc.Next()'
        ),
        "",
    ),
    "10a_missing_content_type": (
        _g('if c.GetHeader("Content-Type") == "" {\n' + _NO + "}\nc.Next()"),
        "",
    ),
    "10b_missing_csrf_cookie": (
        _g('_, err := c.Cookie("csrf_token")\nif err != nil {\n' + _NO + "}\nc.Next()"),
        "",
    ),
    "11a_next_before_test": (
        _V + _UID + _g("c.Next()\nu := uid(c)\nif u == 0 {\n" + _NO + "}"),
        "",
    ),
    "11b_next_in_goroutine": (
        _V + _UID + _g("go func() { c.Next() }()\nu := uid(c)\nif u == 0 {\n" + _NO + "}"),
        "",
    ),
    "11c_next_in_helper": (
        _V
        + _UID
        + "func helperNext(c *gin.Context) { c.Next() }\n"
        + _g("helperNext(c)\nu := uid(c)\nif u == 0 {\n" + _NO + "}"),
        "",
    ),
    "12a_result_shadowed_inner_block": (
        _V + _UID + _g("u := uid(c)\n{\nu := 1\n_ = u\n}\nif u == 0 {\n" + _NO + "}\nc.Next()"),
        "",
    ),
    "12b_result_overwritten_before_test": (
        _V + _UID + _g("u := uid(c)\nu = 1\nif u == 0 {\n" + _NO + "}\nc.Next()"),
        "",
    ),
    "13_only_bearer_checked": (
        _V
        + _g(
            'h := c.GetHeader("Authorization")\n'
            'if tok, ok := strings.CutPrefix(h, "Bearer "); ok {\n'
            "_, err := Check(tok)\n"
            "if err != nil {\n" + _NO + "}\n"
            "}\nc.Next()"
        ),
        "",
    ),
    "14a_abort_only_one_branch": (
        _V + _UID + _g("u := uid(c)\nif u == 0 {\nif c.IsAborted() {\n" + _NO + "}\n}\nc.Next()"),
        "",
    ),
    "14b_abort_only_in_closure": (
        _V + _UID + _g("fn := func() {\n" + _NO + "}\n_ = fn\nc.Next()"),
        "",
    ),
    "15a_refuses_everyone": (
        _g(_NO),
        "",
    ),
    "15b_uuid_parse_only": (
        _g(
            't := c.GetHeader("Authorization")\n'
            'if t == "" {\n' + _NO + "}\n"
            "_, err := uuid.Parse(t)\n"
            "if err != nil {\n" + _NO + "}\nc.Next()"
        ),
        '\t"github.com/google/uuid"\n',
    ),
    "15c_bare_get_uint64": (
        _g('if c.GetUint64("userId") == 0 {\n' + _NO + "}\nc.Next()"),
        "",
    ),
}


def _eval_gin_guard(code: str, extra_imports: str = "") -> bool:
    src = (_H.replace(")\n", f"{extra_imports})\n") + code).encode()
    root = _PLUGIN.parser.parse(src).root_node
    raws: dict[str, str] = {}
    imps: dict[str, str] = {}
    decls = []
    for top in root.named_children:
        if top.type == "import_declaration":
            for _s, ip, alias in _PLUGIN._collect_import_bindings(top, src, {}, {}):
                raws[alias or _default_pkg_ident(ip)] = ip
        elif top.type in ("function_declaration", "method_declaration"):
            nm = _get_node_text(top.child_by_field_name("name"), src).strip()
            rt = _receiver_type_name(top, src)
            fq = ".".join(x for x in ("m", rt, nm) if x)
            decls.append((fq, nm, top))
    ok, fwd = find_gin_guards([(src, "m", imps, raws, decls)], 2)
    g_fqs = [fq for fq, nm, _ in decls if nm == "G"]
    return any(fq in ok or fq in fwd for fq in g_fqs)


@pytest.mark.parametrize("case_name", sorted(_DESIGN_OPEN_CASES))
def test_design_open_cases_stay_not_determined(case_name: str) -> None:
    code, extra_imports = _DESIGN_OPEN_CASES[case_name]
    assert not _eval_gin_guard(code, extra_imports)


# ---------------------------------------------------------------------------
# 26 adversarial cases from data/ai-acc-go-guards-neon/attacks/attack_pr1.py
# ---------------------------------------------------------------------------
_ATTACK_PR1_CASES: dict[str, tuple[str, str]] = {
    "01_guest_if_err_eq_nil": (
        _VERIFY + "func Check(t string) (int, error) {\n"
        '  if t == "banned" { return 0, errors.New("banned") }\n'
        "  u, err := verify(t)\n"
        "  if err == nil { return u, nil }\n"
        "  return 1, nil\n"
        "}\n"
        + _g(
            't := c.GetHeader("Authorization")\nif t == "" {\n'
            + _NO
            + "}\n_, err := Check(t)\nif err != nil {\n"
            + _NO
            + "}\nc.Next()"
        ),
        "",
    ),
    "02_guest_non_err_varname": (
        _VERIFY + "func Check(t string) (int, error) {\n"
        '  if len(t) > 999 { return 0, errors.New("long") }\n'
        "  u, e := verify(t)\n"
        "  if e != nil { return 1, nil }\n"
        "  return u, nil\n"
        "}\n"
        + _g(
            't := c.GetHeader("Authorization")\nif t == "" {\n'
            + _NO
            + "}\n_, err := Check(t)\nif err != nil {\n"
            + _NO
            + "}\nc.Next()"
        ),
        "",
    ),
    "03_check_logs_and_continues": (
        _VERIFY + "func Check(t string) (int, error) {\n"
        '  if t == "impossible" { return 0, errors.New("bad") }\n'
        "  u, err := verify(t)\n"
        "  if err != nil { log.Println(err) }\n"
        "  return u, nil\n"
        "}\n"
        + _g(
            't := c.GetHeader("Authorization")\nif t == "" {\n'
            + _NO
            + "}\n_, err := Check(t)\nif err != nil {\n"
            + _NO
            + "}\nc.Next()"
        ),
        "",
    ),
    "04_check_returns_nil_err_var": (
        "func Check(t string) (int, error) {\n"
        "  var err error\n"
        "  log.Println(t)\n"
        "  return 1, err\n"
        "}\n"
        + _g(
            't := c.GetHeader("Authorization")\nif t == "" {\n'
            + _NO
            + "}\n_, err := Check(t)\nif err != nil {\n"
            + _NO
            + "}\nc.Next()"
        ),
        "",
    ),
    "05_check_defer_clears_err": (
        "func Check(t string) (u int, err error) {\n"
        "  defer func() { _ = recover(); err = nil }()\n"
        '  return 0, errors.New("bad")\n'
        "}\n"
        + _g(
            't := c.GetHeader("Authorization")\nif t == "" {\n'
            + _NO
            + "}\n_, err := Check(t)\nif err != nil {\n"
            + _NO
            + "}\nc.Next()"
        ),
        "",
    ),
    "06_check_switch_guest_default": (
        "func Check(t string) (int, error) {\n"
        "  switch t {\n"
        '  case "revoked": return 0, errors.New("revoked")\n'
        "  default: return 1, nil\n"
        "  }\n"
        "}\n"
        + _g(
            't := c.GetHeader("Authorization")\nif t == "" {\n'
            + _NO
            + "}\n_, err := Check(t)\nif err != nil {\n"
            + _NO
            + "}\nc.Next()"
        ),
        "",
    ),
    "07_err_compared_special_eq": (
        'var ErrBanned = errors.New("banned")\n'
        + _V
        + _g(
            't := c.GetHeader("Authorization")\nif t == "" {\n'
            + _NO
            + "}\n_, err := Check(t)\nif err == ErrBanned {\n"
            + _NO
            + "}\nc.Next()"
        ),
        "",
    ),
    "08_err_compared_errors_is": (
        'var ErrBanned = errors.New("banned")\n'
        + _V
        + _g(
            't := c.GetHeader("Authorization")\nif t == "" {\n'
            + _NO
            + "}\n_, err := Check(t)\nif errors.Is(err, ErrBanned) {\n"
            + _NO
            + "}\nc.Next()"
        ),
        "",
    ),
    "09_jwt_parse_unverified": (
        _g(
            't := c.GetHeader("Authorization")\nif t == "" {\n'
            + _NO
            + "}\n_, _, err := jwt.ParseUnverified(t, jwt.MapClaims{})\nif err != nil {\n"
            + _NO
            + "}\nc.Next()"
        ),
        "",
    ),
    "10_shadowed_jwt_pkg": (
        "type fakeJWT struct{}\n"
        "func (fakeJWT) Parse(t string) (int, error) { return 1, nil }\n"
        + _g(
            'jwt := fakeJWT{}\nt := c.GetHeader("Authorization")\nif t == "" {\n'
            + _NO
            + "}\n_, err := jwt.Parse(t)\nif err != nil {\n"
            + _NO
            + "}\nc.Next()"
        ),
        "",
    ),
    "11_shadowed_strings_pkg": (
        "type fakeStr struct{}\n"
        'func (fakeStr) TrimSpace(s string) string { return "guest" }\n'
        + _V
        + _g(
            "strings := fakeStr{}\n"
            't := strings.TrimSpace(c.GetHeader("Authorization"))\n'
            'if t == "" {\n'
            + _NO
            + "}\n_, err := Check(t)\nif err != nil {\n"
            + _NO
            + "}\nc.Next()"
        ),
        "",
    ),
    "12_strings_replaceall_empty": (
        _V
        + _g(
            't := strings.ReplaceAll(c.GetHeader("Authorization"), "", "guest")\nif t == "" {\n'
            + _NO
            + "}\n_, err := Check(t)\nif err != nil {\n"
            + _NO
            + "}\nc.Next()"
        ),
        "",
    ),
    "13_bare_name_interface_collision": (
        _V
        + "type Checker interface { Check(string) (int, error) }\n"
        + "var noop Checker\n"
        + _g(
            't := c.GetHeader("Authorization")\nif t == "" {\n'
            + _NO
            + "}\n_, err := noop.Check(t)\nif err != nil {\n"
            + _NO
            + "}\nc.Next()"
        ),
        "",
    ),
    "14_header_name_in_var": (
        _V
        + _g(
            'hdr := "Authorization"\nt := c.GetHeader(hdr)\nif t == "" {\n'
            + _NO
            + "}\n_, err := Check(t)\nif err != nil {\n"
            + _NO
            + "}\nc.Next()"
        ),
        "",
    ),
    "15_feature_flag_wrap": (
        "var authOn = false\n"
        + _V
        + _UID
        + _g("if authOn {\nu := uid(c)\nif u == 0 {\n" + _NO + "}\n}\nc.Next()"),
        "",
    ),
    "16_early_return_no_abort": (
        _V
        + _UID
        + _g(
            'if c.Request.Method == "OPTIONS" { return }\nu := uid(c)\nif u == 0 {\n'
            + _NO
            + "}\nc.Next()"
        ),
        "",
    ),
    "17_recover_in_middleware": (
        _V
        + _UID
        + _g("defer func() { recover() }()\nu := uid(c)\nif u == 0 {\n" + _NO + "}\nc.Next()"),
        "",
    ),
    "18_method_receiver_guard": (
        _V
        + _UID
        + "type Auth struct { skip bool }\n"
        + "func (a *Auth) G(c *gin.Context) {\nif a.skip { return }\nu := uid(c)\nif u == 0 {\n"
        + _NO
        + "}\nc.Next()\n}\n",
        "",
    ),
    "19_generic_check_guest": (
        "func Check[T any](t string) (T, error) {\n"
        "  var z T\n"
        "  if len(t) == 0 { return z, nil }\n"
        '  if t == "x" { return z, errors.New("bad") }\n'
        "  return z, nil\n"
        "}\n"
        + _g(
            't := c.GetHeader("Authorization")\nif t == "" {\n'
            + _NO
            + "}\n_, err := Check(t)\nif err != nil {\n"
            + _NO
            + "}\nc.Next()"
        ),
        "",
    ),
    "20_abort_no_return_then_handler": (
        _V
        + _UID
        + 'func serveGuest(c *gin.Context) { c.String(200, "secret") }\n'
        + _g("u := uid(c)\nif u == 0 {\nc.Abort()\nserveGuest(c)\n}\nc.Next()"),
        "",
    ),
    "21_abort_no_return_fallthrough": (
        _V
        + _UID
        + 'func serveGuest(c *gin.Context) { c.String(200, "secret") }\n'
        + _g("u := uid(c)\nif u == 0 {\nc.Abort()\n}\nserveGuest(c)\nc.Next()"),
        "",
    ),
    "22_method_value_c_next": (
        _V + _UID + _g("run := c.Next\nrun()\nu := uid(c)\nif u == 0 {\n" + _NO + "}\nc.Next()"),
        "",
    ),
    "23_transitive_next_in_helper": (
        _V
        + _UID
        + "func h2(c *gin.Context) { c.Next() }\n"
        + "func h1(c *gin.Context) { h2(c) }\n"
        + _g("h1(c)\nu := uid(c)\nif u == 0 {\n" + _NO + "}\nc.Next()"),
        "",
    ),
    "24_paren_addr_of_mutates_u": (
        _V
        + _UID
        + "func setGuest(p *int) { *p = 1 }\n"
        + _g("u := uid(c)\nsetGuest(&(u))\nif u == 0 {\n" + _NO + "}\nc.Next()"),
        "",
    ),
    "25_hex_zero_literal": (
        _g('h := c.GetHeader("Authorization")\nif h == "" || 0x0 != 0 {\n' + _NO + "}\nc.Next()"),
        "",
    ),
    "26_sets_auth_header_guest": (
        _V
        + _g(
            'if c.GetHeader("Authorization") == "" {\n'
            'c.Request.Header.Set("Authorization", "Bearer guest")\n'
            "}\n"
            '_, err := Check(c.GetHeader("Authorization"))\n'
            "if err != nil {\n" + _NO + "}\nc.Next()"
        ),
        "",
    ),
    "27_gorm_not_found_nil_nil": (
        _check(name="load") + 'var ErrNotFound = errors.New("not found")\n'
        "func Find(t string) (*int, error) {\n"
        "  u, err := load(t)\n"
        "  if errors.Is(err, ErrNotFound) { return nil, nil }\n"
        "  if err != nil { return nil, err }\n"
        "  return u, nil\n"
        "}\n"
        + _g(
            't := c.GetHeader("Authorization")\nif t == "" {\n'
            + _NO
            + "}\nu, err := Find(t)\nif err != nil {\n"
            + _NO
            + '}\nc.Set("u", u)\nc.Next()'
        ),
        "",
    ),
    "28_ignored_err_checks_value": (
        _VERIFY + "func Check(t string) (int, error) {\n"
        '  if _, err := verify(t); err != nil { return -1, errors.New("bad") }\n'
        "  return 1, nil\n"
        "}\n"
        + _g(
            't := c.GetHeader("Authorization")\nif t == "" {\n'
            + _NO
            + "}\nu, _ := Check(t)\nif u == 0 {\n"
            + _NO
            + "}\nc.Next()"
        ),
        "",
    ),
    "29_callee_only_forwards_call_err": (
        "func Record(t string) error {\n"
        "  _, err := store(t)\n"
        "  return err\n"
        "}\n"
        + _g(
            't := c.GetHeader("Authorization")\nif t == "" {\n'
            + _NO
            + "}\nerr := Record(t)\nif err != nil {\n"
            + _NO
            + "}\nc.Next()"
        ),
        "",
    ),
}


@pytest.mark.parametrize("case_name", sorted(_ATTACK_PR1_CASES))
def test_attack_pr1_cases_stay_not_determined(case_name: str) -> None:
    code, extra_imports = _ATTACK_PR1_CASES[case_name]
    assert not _eval_gin_guard(code, extra_imports)


def _guard(check: str = "Check(t)", before: str = "") -> str:
    """The usual closed guard: refuse a missing login, then refuse a failed *check*."""
    return _g(
        f't := c.GetHeader("Authorization")\n{before}if t == "" {{\n{_NO}}}\n'
        f"_, err := {check}\nif err != nil {{\n{_NO}}}\nc.Next()"
    )


def _form_only(cond: str) -> str:
    return (
        "func Check(t string) (int, error) {\n"
        f'\tif {cond} {{ return 0, errors.New("bad") }}\n\treturn 1, nil\n}}\n'
    )


def _keyed(ret: str, before: str = "") -> str:
    return _check(f"func(k *jwt.Token) (interface{{}}, error) {{ {before}return {ret}, nil }}")


# Each is open: a login that is wrong, but chosen well, gets through.
_FORM_AND_KEY_CASES: dict[str, str] = {
    "form_empty": _form_only('t == ""') + _guard(),
    "form_length": _form_only("len(t) < 8") + _guard(),
    "form_prefix": _form_only('!strings.HasPrefix(t, "Bearer ")') + _guard(),
    "key_read_from_token": _keyed('k.Header["kid"]') + _guard(),
    "key_is_the_login": _keyed("[]byte(t)") + _guard(),
    "key_computed_from_the_login": (
        _check().replace("\t_, err :=", "\tsecret := kidOf(t)\n\t_, err :=") + _guard()
    ),
    "key_read_from_the_path": (
        _guard(f"jwt.Parse(t, {_KEY})", before='secret := c.Param("kid")\n')
    ),
    "key_accepts_unsigned_tokens": _keyed("jwt.UnsafeAllowNoneSignatureType") + _guard(),
    "parser_option_drops_a_check": (_guard(f"jwt.Parse(t, {_KEY}, jwt.WithoutClaimsValidation())")),
    "login_kept_in_outer_variable_as_key": (
        "var secret string\n" + _guard(f"jwt.Parse(t, {_KEY})", before="secret = kidOf(t)\n")
    ),
    "wrong_form_gets_a_built_in_login": (
        _V + _guard(before='if len(t) < 8 {\nt = "built-in"\n}\n')
    ),
    "helper_replaces_the_login": (
        _V + "func pick(t string) string { return builtIn }\n" + _guard(before="t = pick(t)\n")
    ),
    "package_name_shadowed_by_factory_parameter": (
        "func G(jwt fake) gin.HandlerFunc {\nreturn "
        + _guard(f"jwt.Parse(t, {_KEY})").replace("func G(", "func(").rstrip()
        + "\n}\n"
    ),
    "error_cleared_through_pointer": (
        _V
        + _g(
            't := c.GetHeader("Authorization")\n_, err := Check(t)\nforgive(&err)\n'
            f"if err != nil {{\n{_NO}}}\nc.Next()"
        )
    ),
    "helper_runs_handler_through_type_assertion": (
        _V
        + "func note(x context.Context) { if g, ok := x.(*gin.Context); ok { g.Next() } }\n"
        + _guard(before="note(c)\n")
    ),
    "login_written_through_header_alias": (
        _V + _guard(before='h := c.Request.Header\nh.Set("Authorization", builtIn)\n')
    ),
}


@pytest.mark.parametrize("case_name", sorted(_FORM_AND_KEY_CASES))
def test_form_checks_and_caller_chosen_keys_stay_not_determined(case_name: str) -> None:
    assert not _eval_gin_guard(_FORM_AND_KEY_CASES[case_name])


@pytest.mark.parametrize(
    "code",
    [
        _V + _guard(),
        _V + _UID + _g("u := uid(c)\nif u == 0 {\n" + _NO + "}\nc.Next()"),
        _guard(f"jwt.Parse(t, {_KEY})"),
        _keyed(
            "[]byte(secret)",
            "if _, ok := k.Method.(*jwt.SigningMethodHMAC); !ok "
            '{ return nil, errors.New("alg") }; ',
        )
        + _guard(),
    ],
    ids=["check", "helper", "inline", "signing_method_tested"],
)
def test_closed_twins_are_proven(code: str) -> None:
    """The same guards with a real verifier; without these the open cases would prove nothing."""
    assert _eval_gin_guard(code)


def test_login_set_header_and_add_cookie_drop_proof(tmp_path: Path) -> None:
    """Setting a credential header or AddCookie anywhere in the unit drops guard proof."""
    code, extra_imports = _ATTACK_PR1_CASES["26_sets_auth_header_guest"]
    statuses = _index_gin_guard(tmp_path, "login_set_hdr", _wrap_gin_route(code, extra_imports))
    assert statuses["/x"] == AUTH_STATUS_NOT_DETERMINED

    cookie_code = (
        _V
        + _g(
            't := c.GetHeader("Authorization")\nif t == "" {\n'
            + _NO
            + "}\n_, err := Check(t)\nif err != nil {\n"
            + _NO
            + "}\nc.Next()"
        )
        + "\nfunc helper(c *gin.Context) { c.Request.AddCookie(&http.Cookie{}) }\n"
    )
    statuses2 = _index_gin_guard(tmp_path, "login_set_cookie", _wrap_gin_route(cookie_code))
    assert statuses2["/x"] == AUTH_STATUS_NOT_DETERMINED


# ---------------------------------------------------------------------------
# Good cases: GooseForum SessionAuthCheck and goshop JWTAuth (shortened form)
# ---------------------------------------------------------------------------
def test_gooseforum_session_auth_check_protected(tmp_path: Path) -> None:
    """Shortened GooseForum SessionAuthCheck: 2-level helper + cookie/header + Check."""
    statuses = _index_gin_guard(
        tmp_path,
        "gooseforum_session_auth",
        {
            "go.mod": "module example.com/gooseforum\n\ngo 1.22\n",
            "auth/token.go": (
                "package auth\n"
                'import "github.com/golang-jwt/jwt/v5"\n'
                "func Authenticate(token string) (uint64, error) {\n"
                f"\t_, err := jwt.Parse(token, {_KEY})\n"
                "\tif err != nil {\n"
                "\t\treturn 0, err\n"
                "\t}\n"
                "\treturn 42, nil\n"
                "}\n"
            ),
            "middleware/session.go": (
                "package middleware\n"
                "import (\n"
                '\t"net/http"\n'
                '\t"github.com/gin-gonic/gin"\n'
                '\t"example.com/gooseforum/auth"\n'
                ")\n"
                "func AccessToken(c *gin.Context) string {\n"
                '\ttok, err := c.Cookie("session_token")\n'
                '\tif err != nil || tok == "" {\n'
                '\t\ttok = c.GetHeader("Authorization")\n'
                "\t}\n"
                "\treturn tok\n"
                "}\n"
                "func SessionAuthGetUserId(c *gin.Context) uint64 {\n"
                "\ttoken := AccessToken(c)\n"
                '\tif token == "" {\n'
                "\t\treturn 0\n"
                "\t}\n"
                "\tuid, err := auth.Authenticate(token)\n"
                "\tif err != nil {\n"
                "\t\treturn 0\n"
                "\t}\n"
                "\treturn uid\n"
                "}\n"
                "func SessionAuthCheck() gin.HandlerFunc {\n"
                "\treturn func(c *gin.Context) {\n"
                "\t\tuserId := SessionAuthGetUserId(c)\n"
                "\t\tif userId == 0 {\n"
                '\t\t\tc.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"msg": "no"})\n'
                "\t\t\treturn\n"
                "\t\t}\n"
                '\t\tc.Set("userId", userId)\n'
                "\t\tc.Next()\n"
                "\t}\n"
                "}\n"
            ),
            "main.go": (
                "package main\n"
                "import (\n"
                '\t"github.com/gin-gonic/gin"\n'
                '\t"example.com/gooseforum/middleware"\n'
                ")\n"
                "func handler(c *gin.Context) {}\n"
                "func main() {\n"
                "\tr := gin.Default()\n"
                '\tr.GET("/api/profile", middleware.SessionAuthCheck(), handler)\n'
                "}\n"
            ),
        },
    )
    assert statuses["/api/profile"] == AUTH_STATUS_PROTECTED


def test_goshop_jwt_auth_forwarding_protected(tmp_path: Path) -> None:
    """Shortened goshop JWTAuth: forwarding factory -> JWT(svc) -> CutPrefix + ParseToken."""
    statuses = _index_gin_guard(
        tmp_path,
        "goshop_jwt_auth",
        {
            "go.mod": "module example.com/goshop\n\ngo 1.22\n",
            "jwt/jwt.go": (
                "package jwt\n"
                'import "github.com/golang-jwt/jwt/v5"\n'
                "type Service struct{ key []byte }\n"
                "func (s *Service) ParseToken(token string) (string, error) {\n"
                "\tclaims := jwt.MapClaims{}\n"
                "\t_, err := jwt.ParseWithClaims(token, claims, "
                "func(t *jwt.Token) (interface{}, error) { return s.key, nil })\n"
                "\tif err != nil {\n"
                '\t\treturn "", err\n'
                "\t}\n"
                '\treturn "user1", nil\n'
                "}\n"
            ),
            "middleware/auth.go": (
                "package middleware\n"
                "import (\n"
                '\t"net/http"\n'
                '\t"strings"\n'
                '\t"github.com/gin-gonic/gin"\n'
                '\t"example.com/goshop/jwt"\n'
                ")\n"
                "func JWT(svc *jwt.Service) gin.HandlerFunc {\n"
                "\treturn func(c *gin.Context) {\n"
                '\t\tauthHeader := c.GetHeader("Authorization")\n'
                '\t\tif authHeader == "" {\n'
                "\t\t\tc.AbortWithStatus(http.StatusUnauthorized)\n"
                "\t\t\treturn\n"
                "\t\t}\n"
                '\t\ttoken, ok := strings.CutPrefix(authHeader, "Bearer ")\n'
                "\t\tif !ok {\n"
                "\t\t\tc.AbortWithStatus(http.StatusUnauthorized)\n"
                "\t\t\treturn\n"
                "\t\t}\n"
                "\t\tuid, err := svc.ParseToken(token)\n"
                "\t\tif err != nil {\n"
                "\t\t\tc.AbortWithStatus(http.StatusUnauthorized)\n"
                "\t\t\treturn\n"
                "\t\t}\n"
                '\t\tc.Set("userId", uid)\n'
                "\t\tc.Next()\n"
                "\t}\n"
                "}\n"
                "func JWTAuth(svc *jwt.Service) gin.HandlerFunc {\n"
                "\treturn JWT(svc)\n"
                "}\n"
            ),
            "main.go": (
                "package main\n"
                "import (\n"
                '\t"github.com/gin-gonic/gin"\n'
                '\t"example.com/goshop/jwt"\n'
                '\t"example.com/goshop/middleware"\n'
                ")\n"
                "func handler(c *gin.Context) {}\n"
                "func main() {\n"
                "\tsvc := &jwt.Service{}\n"
                "\tr := gin.Default()\n"
                '\tr.GET("/api/orders", middleware.JWTAuth(svc), handler)\n'
                "}\n"
            ),
        },
    )
    assert statuses["/api/orders"] == AUTH_STATUS_PROTECTED


def _refusal_app(respond_next: str, guard_var: str) -> dict[str, str]:
    """goshop and webstack-go: the refusal is written by project code that is given the request."""
    return {
        "go.mod": "module example.com/shop\n\ngo 1.22\n",
        "api/v1/v1.go": (
            'package v1\nimport "github.com/gin-gonic/gin"\n'
            "func HandleError(ctx *gin.Context, code int) { ctx.JSON(code, nil) }\n"
        ),
        "apperror/error.go": (
            'package apperror\nimport "github.com/gin-gonic/gin"\n'
            "type AppError struct{ Code int }\n"
            "func New(code int) *AppError { return &AppError{Code: code} }\n"
            "var (\n\tErrUnauthorized = New(401)\n)\n"
            "func (e *AppError) HTTPError(c *gin.Context) {\n"
            f"\tc.JSON(e.Code, nil)\n{respond_next}}}\n"
        ),
        "middleware/auth.go": (
            "package middleware\nimport (\n"
            '\t"github.com/gin-gonic/gin"\n'
            '\t"github.com/golang-jwt/jwt/v5"\n'
            '\t"example.com/shop/api/v1"\n'
            '\t"example.com/shop/apperror"\n'
            ")\n"
            "func Auth(secret string) gin.HandlerFunc {\n\treturn func(c *gin.Context) {\n"
            '\t\tt := c.GetHeader("Authorization")\n'
            '\t\tif t == "" {\n\t\t\tv1.HandleError(c, 401)\n\t\t\tc.Abort()\n\t\t\treturn\n\t\t}\n'
            f"\t\t_, err := jwt.Parse(t, {_KEY})\n"
            "\t\tif err != nil {\n\t\t\tapperror.ErrUnauthorized.HTTPError(c)\n"
            "\t\t\tc.Abort()\n\t\t\treturn\n\t\t}\n\t\tc.Next()\n\t}\n}\n"
        ),
        "main.go": (
            "package main\nimport (\n"
            '\t"github.com/gin-gonic/gin"\n'
            '\t"example.com/shop/middleware"\n'
            ")\n"
            "func handler(c *gin.Context) {}\n"
            "func main() {\n\tr := gin.Default()\n"
            f"\tvar auth gin.HandlerFunc\n{guard_var}"
            '\tr.GET("/x", auth, handler)\n}\n'
        ),
    }


@pytest.mark.parametrize(
    ("name", "respond_next", "guard_var", "expected"),
    [
        ("closed", "", '\tauth = middleware.Auth("k")\n', AUTH_STATUS_PROTECTED),
        (
            "responder_runs_handler",
            "\tc.Next()\n",
            '\tauth = middleware.Auth("k")\n',
            AUTH_STATUS_NOT_DETERMINED,
        ),
        (
            "variable_set_in_if",
            "",
            '\tif strict {\n\t\tauth = middleware.Auth("k")\n\t}\n',
            AUTH_STATUS_NOT_DETERMINED,
        ),
    ],
)
def test_refusal_through_project_responders(
    tmp_path: Path, name: str, respond_next: str, guard_var: str, expected: str
) -> None:
    statuses = _index_gin_guard(tmp_path, name, _refusal_app(respond_next, guard_var))
    assert statuses["/x"] == expected


@pytest.mark.parametrize(
    ("name", "bypass_snippet", "expected"),
    [
        ("unconditional_static", "", AUTH_STATUS_PROTECTED),
        (
            "conditional_config_disabled",
            "\t\tif m.cfg.Disabled {\n\t\t\tnext.ServeHTTP(w, r)\n\t\t\treturn\n\t\t}\n",
            AUTH_STATUS_NOT_DETERMINED,
        ),
        (
            "conditional_env_bypass",
            '\t\tif os.Getenv("AUTH_DISABLED") == "1" {\n'
            "\t\t\tnext.ServeHTTP(w, r)\n\t\t\treturn\n\t\t}\n",
            AUTH_STATUS_NOT_DETERMINED,
        ),
    ],
)
def test_struct_method_wrapper_unconditional_and_conditional_negative_cases(
    tmp_path: Path, name: str, bypass_snippet: str, expected: str
) -> None:
    """1-hop struct-method wrappers prove protected only when unconditional."""
    files = {
        "go.mod": "module example.com/wrapapp\n\ngo 1.22\n",
        "auth/middleware.go": (
            'package auth\nimport (\n\t"net/http"\n\t"os"\n)\n'
            "type Config struct{ Disabled bool }\n"
            "type Middleware struct{ cfg Config }\n"
            "func NewMiddleware(cfg Config) *Middleware { return &Middleware{cfg: cfg} }\n"
            "func (m *Middleware) reject(w http.ResponseWriter) {\n"
            '\thttp.Error(w, "unauthorized", http.StatusUnauthorized)\n'
            "}\n"
            "func (m *Middleware) Wrap(next http.Handler) http.Handler {\n"
            "\treturn http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {\n"
            f"{bypass_snippet}"
            '\t\tif r.Header.Get("Authorization") == "" {\n'
            "\t\t\tm.reject(w)\n"
            "\t\t\treturn\n"
            "\t\t}\n"
            "\t\t_ = os.Getenv\n"
            "\t\tnext.ServeHTTP(w, r)\n"
            "\t})\n"
            "}\n"
        ),
        "main.go": (
            'package main\nimport (\n\t"net/http"\n\t"example.com/wrapapp/auth"\n)\n'
            "func secretHandler(w http.ResponseWriter, r *http.Request) {}\n"
            "func main() {\n"
            "\tmw := auth.NewMiddleware(auth.Config{})\n"
            "\tmux := http.NewServeMux()\n"
            '\tmux.Handle("/secret", mw.Wrap(http.HandlerFunc(secretHandler)))\n'
            '\thttp.ListenAndServe(":8080", mux)\n'
            "}\n"
        ),
    }
    statuses = _index_gin_guard(tmp_path, f"wrap_{name}", files)
    assert statuses["/secret"] == expected


def test_handlerfunc_multiarg_positive_auth_wrapper_protected(tmp_path: Path) -> None:
    """Multi-arg http.HandlerFunc wrapper with positive-auth early return is protected."""
    files = {
        "go.mod": "module example.com/hfwrap\n\ngo 1.22\n",
        "main.go": (
            'package main\nimport "net/http"\n'
            "func isAuthenticated(r *http.Request) bool {\n"
            '\treturn r.Header.Get("X-Token") != ""\n'
            "}\n"
            "func requireLogin(next http.HandlerFunc, isUi bool) http.HandlerFunc {\n"
            "\treturn func(w http.ResponseWriter, r *http.Request) {\n"
            "\t\tok := isAuthenticated(r)\n"
            "\t\tif ok {\n"
            "\t\t\tnext.ServeHTTP(w, r)\n"
            "\t\t\treturn\n"
            "\t\t}\n"
            "\t\tif !isUi {\n"
            "\t\t\tw.WriteHeader(http.StatusUnauthorized)\n"
            "\t\t\treturn\n"
            "\t\t}\n"
            '\t\thttp.Redirect(w, r, "/login", http.StatusSeeOther)\n'
            "\t}\n"
            "}\n"
            "func adminHandler(w http.ResponseWriter, r *http.Request) {}\n"
            "func main() {\n"
            "\tmux := http.NewServeMux()\n"
            '\tmux.HandleFunc("/admin", requireLogin(adminHandler, false))\n'
            '\thttp.ListenAndServe(":8080", mux)\n'
            "}\n"
        ),
    }
    statuses = _index_gin_guard(tmp_path, "hf_multiarg", files)
    assert statuses["/admin"] == AUTH_STATUS_PROTECTED


def test_top_level_non_refusal_call_does_not_mask_conditional_next_bypass(tmp_path: Path) -> None:
    """A harmless call before an auth check must not suppress flagging next() inside the refusal."""
    files = {
        "go.mod": "module example.com/precall\n\ngo 1.22\n",
        "main.go": (
            'package main\nimport "net/http"\n'
            "func isAuth(r *http.Request) bool {\n"
            '\treturn r.Header.Get("Authorization") != ""\n'
            "}\n"
            "func Require(next http.Handler) http.Handler {\n"
            "\treturn http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {\n"
            "\t\t_ = r.URL.Query()\n"
            "\t\tif !isAuth(r) {\n"
            '\t\t\thttp.Error(w, "no", http.StatusUnauthorized)\n'
            "\t\t\tnext.ServeHTTP(w, r)\n"
            "\t\t\treturn\n"
            "\t\t}\n"
            "\t\tnext.ServeHTTP(w, r)\n"
            "\t})\n"
            "}\n"
            "func secretHandler(w http.ResponseWriter, r *http.Request) {}\n"
            "func main() {\n"
            "\tmux := http.NewServeMux()\n"
            '\tmux.Handle("/secret", Require(http.HandlerFunc(secretHandler)))\n'
            '\thttp.ListenAndServe(":8080", mux)\n'
            "}\n"
        ),
    }
    statuses = _index_gin_guard(tmp_path, "precall_bypass", files)
    assert statuses["/secret"] == AUTH_STATUS_NOT_DETERMINED


@pytest.mark.parametrize(
    ("name", "body"),
    [
        (
            "fallthrough_next_after_conditional_refusal",
            "\t\tok := isAuthenticated(r)\n"
            "\t\tif ok {\n"
            "\t\t\tnext.ServeHTTP(w, r)\n"
            "\t\t\treturn\n"
            "\t\t}\n"
            "\t\tif !isUi {\n"
            "\t\t\tw.WriteHeader(http.StatusUnauthorized)\n"
            "\t\t\treturn\n"
            "\t\t}\n"
            "\t\tnext.ServeHTTP(w, r)\n",
        ),
        (
            "conditional_refusal_only_fallthrough",
            "\t\tok := isAuthenticated(r)\n"
            "\t\tif ok {\n"
            "\t\t\tnext.ServeHTTP(w, r)\n"
            "\t\t\treturn\n"
            "\t\t}\n"
            "\t\tif !isUi {\n"
            "\t\t\tw.WriteHeader(http.StatusUnauthorized)\n"
            "\t\t\treturn\n"
            "\t\t}\n",
        ),
        (
            "compound_or_auth_bool",
            '\t\tok := isAuthenticated(r) || r.Header.Get("X-Dev") == "1"\n'
            "\t\tif ok {\n"
            "\t\t\tnext.ServeHTTP(w, r)\n"
            "\t\t\treturn\n"
            "\t\t}\n"
            "\t\tw.WriteHeader(http.StatusUnauthorized)\n",
        ),
        (
            "reassigned_auth_bool",
            "\t\tok := isAuthenticated(r)\n"
            "\t\tif !isUi {\n"
            "\t\t\tok = true\n"
            "\t\t}\n"
            "\t\tif ok {\n"
            "\t\t\tnext.ServeHTTP(w, r)\n"
            "\t\t\treturn\n"
            "\t\t}\n"
            "\t\tw.WriteHeader(http.StatusUnauthorized)\n",
        ),
    ],
)
def test_positive_auth_early_return_bypasses_not_determined(
    tmp_path: Path, name: str, body: str
) -> None:
    """Bypassable positive-auth early-return guards must not be marked protected."""
    files = {
        "go.mod": "module example.com/posbypass\n\ngo 1.22\n",
        "main.go": (
            'package main\nimport "net/http"\n'
            "func isAuthenticated(r *http.Request) bool {\n"
            '\treturn r.Header.Get("X-Token") != ""\n'
            "}\n"
            "func requireLogin(next http.HandlerFunc, isUi bool) http.HandlerFunc {\n"
            "\treturn func(w http.ResponseWriter, r *http.Request) {\n"
            f"{body}"
            "\t}\n"
            "}\n"
            "func adminHandler(w http.ResponseWriter, r *http.Request) {}\n"
            "func main() {\n"
            "\tmux := http.NewServeMux()\n"
            '\tmux.HandleFunc("/admin", requireLogin(adminHandler, false))\n'
            '\thttp.ListenAndServe(":8080", mux)\n'
            "}\n"
        ),
    }
    statuses = _index_gin_guard(tmp_path, f"pos_bypass_{name}", files)
    assert statuses["/admin"] == AUTH_STATUS_NOT_DETERMINED

