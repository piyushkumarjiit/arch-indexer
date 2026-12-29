"""Tests for shared login guard resolver (PR 5a)."""

from __future__ import annotations

import pytest

from arch_indexer.core.auth_resolver import (
    EXPRESS_SEMANTICS,
    FASTIFY_HOOK_SEMANTICS,
    GuardRef,
    ResolvedTarget,
    resolve_guards,
)
from arch_indexer.core.auth_status import (
    AUTH_REASON_SETTING_DEPENDENT,
    AUTH_REASON_UNRESOLVED_GUARD,
    AUTH_STATUS_NOT_DETERMINED,
    AUTH_STATUS_OPTIONAL,
    AUTH_STATUS_PROTECTED,
    AUTH_STATUS_PUBLIC,
)


def _make_resolver(
    sources: dict[str, str],
    libraries: dict[str, ResolvedTarget] | None = None,
):
    """Build a name-resolution callback backed by an in-memory file/library map."""
    libs = libraries or {}

    def resolve_name(name: str, from_file: str) -> ResolvedTarget | None:
        if name in libs:
            return libs[name]
        # Strip call args if present for function lookup (e.g. "validate(authSchema)")
        base = name.split("(", 1)[0].strip()
        if base in libs:
            return libs[base]
        for fp, src in sources.items():
            # Simple symbol match in file source
            if (
                f"function {base}(" in src
                or f"function {base} (" in src
                or f"const {base} =" in src
                or f"const {base}=" in src
                or f"export async function {base}(" in src
                or f"export function {base}(" in src
            ):
                return ResolvedTarget(
                    kind="function",
                    file_path=fp,
                    source=src,
                    symbol=base,
                )
        return None

    return resolve_name


def test_name_never_proves_login():
    """A guard that checks a session and sends 401 is protected; same name with next() is not."""
    protected_src = """
    export function requireAuth(req, res, next) {
      if (!req.session?.user) {
        return res.status(401).json({ error: "Unauthorized" });
      }
      next();
    }
    """
    noop_src = """
    export function requireAuth(req, res, next) {
      next();
    }
    """
    res_prot = resolve_guards(
        [GuardRef(name="requireAuth", file_path="routes.ts")],
        resolve_name=_make_resolver({"auth.ts": protected_src}),
        framework=EXPRESS_SEMANTICS,
    )
    assert res_prot.status == AUTH_STATUS_PROTECTED
    assert res_prot.auth_symbols == ["requireAuth"]
    assert "auth.ts" in res_prot.files_read

    res_noop = resolve_guards(
        [GuardRef(name="requireAuth", file_path="routes.ts")],
        resolve_name=_make_resolver({"auth.ts": noop_src}),
        framework=EXPRESS_SEMANTICS,
    )
    assert res_noop.status == AUTH_STATUS_PUBLIC
    assert res_noop.auth_symbols == []


def test_400_or_429_before_401_is_protected():
    """A guard that returns 400 or 429 first and 401 for missing identity is protected."""
    src = """
    export function guard(req, res, next) {
      if (!req.body.name) {
        return res.status(400).json({ error: "bad request" });
      }
      if (isRateLimited(req)) {
        return res.status(429).json({ error: "too many requests" });
      }
      if (!req.user) {
        return res.status(401).json({ error: "unauthorized" });
      }
      next();
    }
    """
    result = resolve_guards(
        [GuardRef(name="guard", file_path="routes.ts")],
        resolve_name=_make_resolver({"guard.ts": src}),
        framework=EXPRESS_SEMANTICS,
    )
    assert result.status == AUTH_STATUS_PROTECTED
    assert result.auth_symbols == ["guard"]


def test_only_400_or_429_is_ignored():
    """A guard that only returns 400 or 429 is ignored."""
    src = """
    export function rateLimitAndValidate(req, res, next) {
      if (!req.body.email) {
        return res.status(400).json({ error: "missing email" });
      }
      if (tooMany(req)) {
        return res.status(429).json({ error: "slow down" });
      }
      next();
    }
    """
    result = resolve_guards(
        [GuardRef(name="rateLimitAndValidate", file_path="routes.ts")],
        resolve_name=_make_resolver({"mw.ts": src}),
        framework=EXPRESS_SEMANTICS,
    )
    assert result.status == AUTH_STATUS_PUBLIC
    assert result.auth_symbols == []


def test_403_for_api_disabled_then_next_is_not_protected():
    """A 403 for 'API disabled', then next(), is not protected."""
    src = """
    export function apiEnabledGuard(req, res, next) {
      if (!config.apiEnabled) {
        return res.status(403).json({ error: "API disabled" });
      }
      next();
    }
    """
    result = resolve_guards(
        [GuardRef(name="apiEnabledGuard", file_path="routes.ts")],
        resolve_name=_make_resolver({"mw.ts": src}),
        framework=EXPRESS_SEMANTICS,
    )
    assert result.status == AUTH_STATUS_PUBLIC
    assert result.auth_symbols == []


def test_setting_dependent_refusal_is_not_determined():
    """A guard that refuses only in some settings is not_determined (setting_dependent)."""
    src = """
    export function apiAuth(req, res, next) {
      if (settings.disableAuth) {
        return next();
      }
      if (!req.headers.authorization) {
        return res.status(401).json({ error: "Unauthorized" });
      }
      next();
    }
    """
    result = resolve_guards(
        [GuardRef(name="apiAuth", file_path="routes.ts")],
        resolve_name=_make_resolver({"auth.ts": src}),
        framework=EXPRESS_SEMANTICS,
    )
    assert result.status == AUTH_STATUS_NOT_DETERMINED
    assert result.reason == AUTH_REASON_SETTING_DEPENDENT
    assert result.auth_symbols == []


def test_caught_refusal_followed_by_next_is_not_protected():
    """A refusal caught by try, followed by next(), is not protected."""
    src = """
    export function softAuth(req, res, next) {
      try {
        const token = req.headers.authorization;
        if (!token) {
          throw new UnauthorizedError("missing");
        }
        req.user = token;
      } catch (err) {
        // ignore auth failure
      }
      next();
    }
    """
    result = resolve_guards(
        [GuardRef(name="softAuth", file_path="routes.ts")],
        resolve_name=_make_resolver({"auth.ts": src}),
        framework=EXPRESS_SEMANTICS,
    )
    assert result.status == AUTH_STATUS_OPTIONAL
    assert result.auth_symbols == []


def test_sending_versus_building():
    """Verify send vs build: reply.unauthorized refuses; next() and unreturned builder do not."""
    fastify_src = """
    export async function fastifyGuard(req, reply) {
      if (!req.headers.authorization) {
        reply.unauthorized();
      }
    }
    """
    res_fastify = resolve_guards(
        [GuardRef(name="fastifyGuard", file_path="routes.ts")],
        resolve_name=_make_resolver({"fastify.ts": fastify_src}),
        framework=FASTIFY_HOOK_SEMANTICS,
    )
    assert res_fastify.status == AUTH_STATUS_PROTECTED

    express_next_src = """
    export function sendThenNext(req, res, next) {
      if (!req.user) {
        res.status(401).json({ error: "ignored" });
      }
      next();
    }
    """
    res_next = resolve_guards(
        [GuardRef(name="sendThenNext", file_path="routes.ts")],
        resolve_name=_make_resolver({"express.ts": express_next_src}),
        framework=EXPRESS_SEMANTICS,
    )
    assert res_next.status != AUTH_STATUS_PROTECTED
    assert res_next.auth_symbols == []

    nextjs_unreturned_src = """
    export function unreturnedBuilder(req) {
      if (!req.headers.authorization) {
        NextResponse.json({ error: "Unauthorized" }, { status: 401 });
      }
    }
    """
    res_unreturned = resolve_guards(
        [GuardRef(name="unreturnedBuilder", file_path="routes.ts")],
        resolve_name=_make_resolver({"next.ts": nextjs_unreturned_src}),
        framework=FASTIFY_HOOK_SEMANTICS,
    )
    assert res_unreturned.status != AUTH_STATUS_PROTECTED
    assert res_unreturned.auth_symbols == []

    nextjs_returned_src = """
    export function returnedBuilder(req) {
      if (!req.headers.authorization) {
        return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
      }
    }
    """
    res_returned = resolve_guards(
        [GuardRef(name="returnedBuilder", file_path="routes.ts")],
        resolve_name=_make_resolver({"next_ret.ts": nextjs_returned_src}),
        framework=FASTIFY_HOOK_SEMANTICS,
    )
    assert res_returned.status == AUTH_STATUS_PROTECTED


def test_optional_guard_sets_req_user_and_continues():
    """A guard that sets req.user if present and always continues is optional."""
    src = """
    export function optionalAuth(req, res, next) {
      const token = req.headers.authorization;
      if (token) {
        req.user = decodeToken(token);
      }
      next();
    }
    """
    result = resolve_guards(
        [GuardRef(name="optionalAuth", file_path="routes.ts")],
        resolve_name=_make_resolver({"opt.ts": src}),
        framework=EXPRESS_SEMANTICS,
    )
    assert result.status == AUTH_STATUS_OPTIONAL
    assert result.auth_symbols == []


def test_validate_auth_schema_rejecting_400_is_ignored():
    """validate(authSchema) rejecting with 400 is ignored."""
    src = """
    export function validate(schema) {
      return (req, res, next) => {
        const parsed = schema.safeParse(req.body);
        if (!parsed.success) {
          return res.status(400).json({ error: "invalid input" });
        }
        next();
      };
    }
    """
    result = resolve_guards(
        [GuardRef(name="validate", file_path="routes.ts", call_text="validate(authSchema)")],
        resolve_name=_make_resolver({"validate.ts": src}),
        framework=EXPRESS_SEMANTICS,
    )
    assert result.status == AUTH_STATUS_PUBLIC
    assert result.auth_symbols == []


def test_returned_refusal_and_off_switch():
    """A returned refusal counts, and passing the off switch cancels it (umami parseRequest)."""
    src = """
    export async function parseRequest(req, schema, options) {
      let error;
      let auth;
      if (schema) {
        if (!req.body) {
          error = () => badRequest();
        }
      }
      if (!error && !options?.skipAuth) {
        auth = await checkAuth(req);
        if (!auth) {
          error = () => unauthorized();
        }
      }
      return { auth, error };
    }
    export async function checkAuth(req) {
      return req.headers.authorization;
    }
    export function badRequest() {
      return Response.json({ error: "bad" }, { status: 400 });
    }
    export function unauthorized() {
      return Response.json({ error: "unauth" }, { status: 401 });
    }
    """
    resolver = _make_resolver({"request.ts": src})

    res_protected = resolve_guards(
        [
            GuardRef(
                name="parseRequest",
                file_path="route.ts",
                call_text="parseRequest(request, schema)",
                in_handler=True,
            )
        ],
        resolve_name=resolver,
        framework=FASTIFY_HOOK_SEMANTICS,
    )
    assert res_protected.status == AUTH_STATUS_PROTECTED
    assert res_protected.auth_symbols == ["parseRequest"]

    res_skipped = resolve_guards(
        [
            GuardRef(
                name="parseRequest",
                file_path="route.ts",
                call_text="parseRequest(request, schema, { skipAuth: true })",
                in_handler=True,
            )
        ],
        resolve_name=resolver,
        framework=FASTIFY_HOOK_SEMANTICS,
    )
    assert res_skipped.status == AUTH_STATUS_PUBLIC
    assert res_skipped.auth_symbols == []


def test_cross_file_helper_and_cycle_protection():
    """A helper that sends 401 two files away is followed; a cycle ends in Class C."""
    entry_src = """
    export function authGuard(req, res, next) {
      if (!req.user) {
        return rejectAnon(res);
      }
      next();
    }
    """
    mid_src = """
    export function rejectAnon(res) {
      return sendUnauthorized(res);
    }
    """
    leaf_src = """
    export function sendUnauthorized(res) {
      return res.status(401).json({ error: "Unauthorized" });
    }
    """
    res_cross = resolve_guards(
        [GuardRef(name="authGuard", file_path="routes.ts")],
        resolve_name=_make_resolver({"a.ts": entry_src, "b.ts": mid_src, "c.ts": leaf_src}),
        framework=EXPRESS_SEMANTICS,
    )
    assert res_cross.status == AUTH_STATUS_PROTECTED
    assert set(res_cross.files_read) >= {"a.ts", "b.ts", "c.ts"}

    cycle_a = """
    export function cycleGuard(req, res, next) {
      if (!req.user) {
        return cycleB(req, res);
      }
      next();
    }
    """
    cycle_b = """
    export function cycleB(req, res) {
      return cycleGuard(req, res, () => {});
    }
    """
    res_cycle = resolve_guards(
        [GuardRef(name="cycleGuard", file_path="routes.ts")],
        resolve_name=_make_resolver({"ca.ts": cycle_a, "cb.ts": cycle_b}),
        framework=EXPRESS_SEMANTICS,
    )
    assert res_cycle.status == AUTH_STATUS_NOT_DETERMINED
    assert res_cycle.reason == AUTH_REASON_UNRESOLVED_GUARD


def test_csrf_check_is_ignored():
    """A CSRF check is ignored."""
    src = """
    export function csrfGuard(req, res, next) {
      if (!req.headers["x-csrf-token"]) {
        return res.status(403).json({ error: "invalid csrf" });
      }
      next();
    }
    """
    result = resolve_guards(
        [GuardRef(name="csrfGuard", file_path="routes.ts")],
        resolve_name=_make_resolver({"csrf.ts": src}),
        framework=EXPRESS_SEMANTICS,
    )
    assert result.status == AUTH_STATUS_PUBLIC
    assert result.auth_symbols == []


def test_unresolved_guard_and_precedence():
    """Unresolved guard yields not_determined; protected beats not_determined."""
    prot_src = """
    export function requireUser(req, res, next) {
      if (!req.user) return res.status(401).end();
      next();
    }
    """
    resolver = _make_resolver({"auth.ts": prot_src})

    res_unres = resolve_guards(
        [GuardRef(name="unknownMiddleware", file_path="routes.ts")],
        resolve_name=resolver,
        framework=EXPRESS_SEMANTICS,
    )
    assert res_unres.status == AUTH_STATUS_NOT_DETERMINED
    assert res_unres.reason == AUTH_REASON_UNRESOLVED_GUARD
    assert res_unres.auth_symbols == []

    res_mixed = resolve_guards(
        [
            GuardRef(name="unknownMiddleware", file_path="routes.ts"),
            GuardRef(name="requireUser", file_path="routes.ts"),
        ],
        resolve_name=resolver,
        framework=EXPRESS_SEMANTICS,
    )
    assert res_mixed.status == AUTH_STATUS_PROTECTED
    assert res_mixed.auth_symbols == ["requireUser"]


def test_absence_variants_and_unknown_comparison():
    """Length tests, null/undefined checks, and unknown comparisons behave per contract."""
    len_src = """
    export function apiKeyGuard(req, res, next) {
      const key = req.headers["x-api-key"];
      if (!key || key.length !== 32) {
        return res.sendStatus(401);
      }
      next();
    }
    """
    res_len = resolve_guards(
        [GuardRef(name="apiKeyGuard", file_path="routes.ts")],
        resolve_name=_make_resolver({"key.ts": len_src}),
        framework=EXPRESS_SEMANTICS,
    )
    assert res_len.status == AUTH_STATUS_PROTECTED

    role_src = """
    export function roleOnly(req, res, next) {
      if (req.user.role !== "admin") {
        return res.status(403).end();
      }
      next();
    }
    """
    res_role = resolve_guards(
        [GuardRef(name="roleOnly", file_path="routes.ts")],
        resolve_name=_make_resolver({"role.ts": role_src}),
        framework=EXPRESS_SEMANTICS,
    )
    assert res_role.status == AUTH_STATUS_NOT_DETERMINED
    assert res_role.reason == AUTH_REASON_UNRESOLVED_GUARD


def test_refusal_variants_redirect_and_next_err():
    """Login redirect and next(UnauthorizedError) count as login refusals."""
    redir_src = """
    export function ssoGuard(req, res, next) {
      if (!req.session?.userId) {
        return res.redirect("/auth/login");
      }
      next();
    }
    """
    res_redir = resolve_guards(
        [GuardRef(name="ssoGuard", file_path="routes.ts")],
        resolve_name=_make_resolver({"sso.ts": redir_src}),
        framework=EXPRESS_SEMANTICS,
    )
    assert res_redir.status == AUTH_STATUS_PROTECTED

    next_err_src = """
    export function errGuard(req, res, next) {
      if (!req.user) {
        return next(new UnauthorizedError("no user"));
      }
      next();
    }
    """
    res_err = resolve_guards(
        [GuardRef(name="errGuard", file_path="routes.ts")],
        resolve_name=_make_resolver({"err.ts": next_err_src}),
        framework=EXPRESS_SEMANTICS,
    )
    assert res_err.status == AUTH_STATUS_PROTECTED


def test_depth_limit_and_login_endpoint_body_ignored():
    """Depth > 4 ends in Class C; request body alone (login endpoint) is ignored."""
    chain = {
        f"f{i}.ts": (
            f"export function h{i}(req, res, next) "
            f"{{ if (!req.user) return h{i + 1}(req, res, next); next(); }}"
            if i == 0
            else f"export function h{i}(req, res, next) {{ return h{i + 1}(req, res, next); }}"
        )
        for i in range(5)
    }
    chain["f5.ts"] = "export function h5(req, res, next) { return res.status(401).end(); }"

    res_deep = resolve_guards(
        [GuardRef(name="h0", file_path="routes.ts")],
        resolve_name=_make_resolver(chain),
        framework=EXPRESS_SEMANTICS,
    )
    assert res_deep.status == AUTH_STATUS_NOT_DETERMINED
    assert res_deep.reason == AUTH_REASON_UNRESOLVED_GUARD

    login_src = """
    export function loginHandler(req, res, next) {
      if (!req.body.username || !req.body.password) {
        return res.status(401).json({ error: "bad credentials" });
      }
      next();
    }
    """
    res_login = resolve_guards(
        [GuardRef(name="loginHandler", file_path="routes.ts")],
        resolve_name=_make_resolver({"login.ts": login_src}),
        framework=EXPRESS_SEMANTICS,
    )
    assert res_login.status == AUTH_STATUS_PUBLIC
    assert res_login.auth_symbols == []


def test_factory_literal_args_and_fallthrough_semantics():
    """Factory literal args (required=false) and Fastify fallthrough semantics."""
    factory_src = """
    export function authorizer(options) {
      return (req, res, next) => {
        if (!req.user && options?.required) {
          return res.status(401).end();
        }
        next();
      };
    }
    """
    res_opt = resolve_guards(
        [
            GuardRef(
                name="authorizer",
                file_path="routes.ts",
                call_text="authorizer({ required: false })",
            )
        ],
        resolve_name=_make_resolver({"fac.ts": factory_src}),
        framework=EXPRESS_SEMANTICS,
    )
    assert res_opt.status == AUTH_STATUS_OPTIONAL

    fastify_opt_src = """
    export async function attachUser(req, reply) {
      if (req.headers.authorization) {
        req.user = decode(req.headers.authorization);
      }
    }
    """
    res_fastify_opt = resolve_guards(
        [GuardRef(name="attachUser", file_path="routes.ts")],
        resolve_name=_make_resolver({"fopt.ts": fastify_opt_src}),
        framework=FASTIFY_HOOK_SEMANTICS,
    )
    assert res_fastify_opt.status == AUTH_STATUS_OPTIONAL


def test_unresolved_before_id_read_and_symbol_mismatch():
    """Missing/cyclic targets before reading identity and mismatched symbols are not_determined."""
    res_missing_body = resolve_guards(
        [GuardRef(name="missingFn", file_path="routes.ts")],
        resolve_name=lambda n, f: ResolvedTarget(
            kind="function",
            file_path="missing.ts",
            source="export const x = 1;",
            symbol="missingFn",
        ),
        framework=EXPRESS_SEMANTICS,
    )
    assert res_missing_body.status == AUTH_STATUS_NOT_DETERMINED
    assert res_missing_body.reason == AUTH_REASON_UNRESOLVED_GUARD

    unrelated_src = """
    export const requireAuth = makeGuard();
    export function formatError() {
      return { error: "bad" };
    }
    """
    res_mismatch = resolve_guards(
        [GuardRef(name="requireAuth", file_path="routes.ts")],
        resolve_name=_make_resolver({"auth.ts": unrelated_src}),
        framework=EXPRESS_SEMANTICS,
    )
    assert res_mismatch.status == AUTH_STATUS_NOT_DETERMINED
    assert res_mismatch.reason == AUTH_REASON_UNRESOLVED_GUARD


def test_dynamic_and_shorthand_options_not_truthy():
    """Shorthand and dynamic option properties are unknown, never literal True."""
    src = """
    export async function parseRequest(req, schema, options) {
      let error;
      let auth;
      if (!options?.skipAuth) {
        auth = req.headers.authorization;
        if (!auth) {
          error = () => Response.json({ error: "unauth" }, { status: 401 });
        }
      }
      return { auth, error };
    }
    """
    resolver = _make_resolver({"req.ts": src})
    for call in (
        "parseRequest(request, schema, { skipAuth })",
        "parseRequest(request, schema, { skipAuth: config.isPublic })",
    ):
        res = resolve_guards(
            [GuardRef(name="parseRequest", file_path="route.ts", call_text=call, in_handler=True)],
            resolve_name=resolver,
            framework=FASTIFY_HOOK_SEMANTICS,
        )
        assert res.status == AUTH_STATUS_NOT_DETERMINED
        assert res.reason == AUTH_REASON_SETTING_DEPENDENT


def test_helper_multi_outcome_and_unreturned_vs_thrown():
    """Multi-outcome helpers preserve outcomes; unreturned builders/sends do not refuse."""
    mixed_stop_ref_src = """
    export function guard(req, res, next) {
      if (!req.user) {
        return checkOrBad(req, res);
      }
      next();
    }
    export function checkOrBad(req, res) {
      if (!req.headers["x-tenant"]) {
        return res.status(400).json({ error: "bad" });
      }
      return res.status(401).json({ error: "unauth" });
    }
    """
    res_stop_ref = resolve_guards(
        [GuardRef(name="guard", file_path="routes.ts")],
        resolve_name=_make_resolver({"h.ts": mixed_stop_ref_src}),
        framework=EXPRESS_SEMANTICS,
    )
    assert res_stop_ref.status == AUTH_STATUS_PROTECTED

    setting_helper_src = """
    export function guard(req, res, next) {
      return maybeAuth(req, res, next);
    }
    export function maybeAuth(req, res, next) {
      if (settings.disableAuth) {
        return next();
      }
      if (!req.user) {
        return res.status(401).end();
      }
      next();
    }
    """
    res_setting = resolve_guards(
        [GuardRef(name="guard", file_path="routes.ts")],
        resolve_name=_make_resolver({"sh.ts": setting_helper_src}),
        framework=EXPRESS_SEMANTICS,
    )
    assert res_setting.status == AUTH_STATUS_NOT_DETERMINED
    assert res_setting.reason == AUTH_REASON_SETTING_DEPENDENT

    unreturned_src = """
    export function guard(req, res, next) {
      if (!req.user) {
        unauthorized();
        sendUnauthorized(res);
      }
      next();
    }
    export function unauthorized() {
      return Response.json({ error: "unauth" }, { status: 401 });
    }
    export function sendUnauthorized(res) {
      return res.status(401).json({ error: "unauth" });
    }
    """
    res_unret = resolve_guards(
        [GuardRef(name="guard", file_path="routes.ts")],
        resolve_name=_make_resolver({"u.ts": unreturned_src}),
        framework=EXPRESS_SEMANTICS,
    )
    assert res_unret.status == AUTH_STATUS_OPTIONAL

    thrown_src = """
    export function guard(req, res, next) {
      assertAuth(req);
      next();
    }
    export function assertAuth(req) {
      if (settings.disableAuth) return;
      if (!req.user) throw new UnauthorizedError("no user");
    }
    """
    res_thrown = resolve_guards(
        [GuardRef(name="guard", file_path="routes.ts")],
        resolve_name=_make_resolver({"t.ts": thrown_src}),
        framework=EXPRESS_SEMANTICS,
    )
    assert res_thrown.status == AUTH_STATUS_NOT_DETERMINED
    assert res_thrown.reason == AUTH_REASON_SETTING_DEPENDENT


def test_express_early_return_and_non_error_send():
    """Express early returns and 2xx sends stop without reaching next()."""
    options_src = """
    export function guard(req, res, next) {
      if (req.method === "OPTIONS") {
        return res.status(204).end();
      }
      if (!req.user) {
        return res.status(401).end();
      }
      next();
    }
    """
    res_opt = resolve_guards(
        [GuardRef(name="guard", file_path="routes.ts")],
        resolve_name=_make_resolver({"opt.ts": options_src}),
        framework=EXPRESS_SEMANTICS,
    )
    assert res_opt.status == AUTH_STATUS_PROTECTED

    bare_ret_src = """
    export function guard(req, res, next) {
      if (!req.user) {
        return;
      }
      next();
    }
    """
    res_bare = resolve_guards(
        [GuardRef(name="guard", file_path="routes.ts")],
        resolve_name=_make_resolver({"bare.ts": bare_ret_src}),
        framework=EXPRESS_SEMANTICS,
    )
    assert res_bare.status == AUTH_STATUS_NOT_DETERMINED


def test_length_comparisons_and_reassignment_state_clearing():
    """Length comparisons respect operator/order; reassignment clears prior state."""
    len_eq_zero = """
    export function guard(req, res, next) {
      const key = req.headers["x-api-key"];
      if (!key || key.length === 0) {
        return res.status(401).end();
      }
      next();
    }
    """
    assert (
        resolve_guards(
            [GuardRef(name="guard", file_path="routes.ts")],
            resolve_name=_make_resolver({"l1.ts": len_eq_zero}),
            framework=EXPRESS_SEMANTICS,
        ).status
        == AUTH_STATUS_PROTECTED
    )

    len_gt_zero = """
    export function guard(req, res, next) {
      const key = req.headers["x-api-key"];
      if (0 < key.length) {
        return next();
      }
      return res.status(401).end();
    }
    """
    assert (
        resolve_guards(
            [GuardRef(name="guard", file_path="routes.ts")],
            resolve_name=_make_resolver({"l2.ts": len_gt_zero}),
            framework=EXPRESS_SEMANTICS,
        ).status
        == AUTH_STATUS_PROTECTED
    )

    reassign_src = """
    export function guard(req, res, next) {
      let allow;
      allow = config.disableAuth;
      if (allow) {
        return next();
      }
      if (!req.user) {
        return res.status(401).end();
      }
      next();
    }
    """
    res_reassign = resolve_guards(
        [GuardRef(name="guard", file_path="routes.ts")],
        resolve_name=_make_resolver({"ra.ts": reassign_src}),
        framework=EXPRESS_SEMANTICS,
    )
    assert res_reassign.status == AUTH_STATUS_NOT_DETERMINED
    assert res_reassign.reason == AUTH_REASON_SETTING_DEPENDENT

    clear_err_src = """
    export function handler(req) {
      let error = () => Response.json({ error: "unauth" }, { status: 401 });
      error = null;
      const auth = req.headers.authorization;
      return { auth, error };
    }
    """
    res_clear = resolve_guards(
        [GuardRef(name="handler", file_path="routes.ts", in_handler=True)],
        resolve_name=_make_resolver({"ce.ts": clear_err_src}),
        framework=FASTIFY_HOOK_SEMANTICS,
    )
    assert res_clear.status == AUTH_STATUS_OPTIONAL


def test_headers_get_and_short_circuit_skip_auth():
    """headers.get('authorization') reads identity; short-circuited && does not."""
    hdr_get_src = """
    export function authCheck(request) {
      if (!request.headers.get("authorization")) {
        return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
      }
    }
    """
    res_hdr = resolve_guards(
        [GuardRef(name="authCheck", file_path="routes.ts")],
        resolve_name=_make_resolver({"hg.ts": hdr_get_src}),
        framework=FASTIFY_HOOK_SEMANTICS,
    )
    assert res_hdr.status == AUTH_STATUS_PROTECTED

    factory_sc_src = """
    export function makeGuard(options) {
      return (req, res, next) => {
        if (!options?.skipAuth && !req.user) {
          return res.status(401).end();
        }
        next();
      };
    }
    """
    res_fsc = resolve_guards(
        [
            GuardRef(
                name="makeGuard",
                file_path="routes.ts",
                call_text="makeGuard({ skipAuth: true })",
            )
        ],
        resolve_name=_make_resolver({"fsc.ts": factory_sc_src}),
        framework=EXPRESS_SEMANTICS,
    )
    assert res_fsc.status == AUTH_STATUS_PUBLIC


def test_statement_helper_wrapper_two_step_send_and_var_return():
    """Statement-called wrappers, two-step res.status(401); res.json(), and return err."""
    wrapper_src = """
    export function guard(req, res, next) {
      requireAuth(req, res, next);
    }
    export function requireAuth(req, res, next) {
      if (!req.user) {
        return res.status(401).json({ error: "Unauthorized" });
      }
      next();
    }
    """
    assert (
        resolve_guards(
            [GuardRef(name="guard", file_path="routes.ts")],
            resolve_name=_make_resolver({"w.ts": wrapper_src}),
            framework=EXPRESS_SEMANTICS,
        ).status
        == AUTH_STATUS_PROTECTED
    )

    setting_wrap_src = """
    export function guard(req, res, next) {
      if (settings.disableAuth) {
        allowThrough(req, res, next);
        return;
      }
      if (!req.user) {
        sendUnauthorized(res);
        return;
      }
      next();
    }
    export function allowThrough(req, res, next) {
      return next();
    }
    export function sendUnauthorized(res) {
      return res.status(401).json({ error: "Unauthorized" });
    }
    """
    res_sw = resolve_guards(
        [GuardRef(name="guard", file_path="routes.ts")],
        resolve_name=_make_resolver({"sw.ts": setting_wrap_src}),
        framework=EXPRESS_SEMANTICS,
    )
    assert res_sw.status == AUTH_STATUS_NOT_DETERMINED
    assert res_sw.reason == AUTH_REASON_SETTING_DEPENDENT

    two_step_src = """
    export function guard(req, res, next) {
      if (!req.user) {
        res.status(401);
        res.json({ error: "Unauthorized" });
        return;
      }
      next();
    }
    """
    assert (
        resolve_guards(
            [GuardRef(name="guard", file_path="routes.ts")],
            resolve_name=_make_resolver({"ts.ts": two_step_src}),
            framework=EXPRESS_SEMANTICS,
        ).status
        == AUTH_STATUS_PROTECTED
    )

    var_ret_src = """
    export function guard(req) {
      let err;
      if (!req.headers.authorization) {
        err = NextResponse.json({ error: "Unauthorized" }, { status: 401 });
      }
      if (err) {
        return err;
      }
    }
    """
    assert (
        resolve_guards(
            [GuardRef(name="guard", file_path="routes.ts")],
            resolve_name=_make_resolver({"vr.ts": var_ret_src}),
            framework=FASTIFY_HOOK_SEMANTICS,
        ).status
        == AUTH_STATUS_PROTECTED
    )


def test_two_hop_statement_helper_and_default_params():
    """Two-hop statement helper preserves sent; omitted default params are bound."""
    two_hop_src = """
    export function guard(req, res, next) {
      if (!req.user) {
        rejectAnon(res);
        return;
      }
      next();
    }
    export function rejectAnon(res) {
      return sendUnauthorized(res);
    }
    export function sendUnauthorized(res) {
      return res.status(401).json({ error: "Unauthorized" });
    }
    """
    assert (
        resolve_guards(
            [GuardRef(name="guard", file_path="routes.ts")],
            resolve_name=_make_resolver({"th.ts": two_hop_src}),
            framework=EXPRESS_SEMANTICS,
        ).status
        == AUTH_STATUS_PROTECTED
    )

    default_bool_src = """
    export function makeGuard(required = true) {
      return (req, res, next) => {
        if (required && !req.user) {
          return res.status(401).end();
        }
        next();
      };
    }
    """
    assert (
        resolve_guards(
            [GuardRef(name="makeGuard", file_path="routes.ts", call_text="makeGuard()")],
            resolve_name=_make_resolver({"db.ts": default_bool_src}),
            framework=EXPRESS_SEMANTICS,
        ).status
        == AUTH_STATUS_PROTECTED
    )

    default_obj_src = """
    export function makeGuard(options = { required: true }) {
      return (req, res, next) => {
        if (!req.user && options?.required) {
          return res.status(401).end();
        }
        next();
      };
    }
    """
    assert (
        resolve_guards(
            [GuardRef(name="makeGuard", file_path="routes.ts", call_text="makeGuard()")],
            resolve_name=_make_resolver({"do.ts": default_obj_src}),
            framework=EXPRESS_SEMANTICS,
        ).status
        == AUTH_STATUS_PROTECTED
    )


def test_destructured_id_chained_call_and_empty_string_neq():
    """Object destructuring, chained call args, and !== '' behave per contract."""
    destr_src = """
    export function guard(req, res, next) {
      const { user } = req;
      if (!user) {
        return res.status(401).end();
      }
      next();
    }
    """
    assert (
        resolve_guards(
            [GuardRef(name="guard", file_path="routes.ts")],
            resolve_name=_make_resolver({"d1.ts": destr_src}),
            framework=EXPRESS_SEMANTICS,
        ).status
        == AUTH_STATUS_PROTECTED
    )

    destr_hdr_src = """
    export function guard(req, res, next) {
      const { authorization: tok } = req.headers;
      if (tok !== "") {
        return next();
      }
      return res.status(401).end();
    }
    """
    assert (
        resolve_guards(
            [GuardRef(name="guard", file_path="routes.ts")],
            resolve_name=_make_resolver({"d2.ts": destr_hdr_src}),
            framework=EXPRESS_SEMANTICS,
        ).status
        == AUTH_STATUS_NOT_DETERMINED
    )

    chained_src = """
    export function makeGuard(options) {
      return (req, res, next) => {
        if (!options?.skipAuth && !req.user) {
          return res.status(401).end();
        }
        next();
      };
    }
    """
    assert (
        resolve_guards(
            [
                GuardRef(
                    name="makeGuard",
                    file_path="routes.ts",
                    call_text="authFactory().makeGuard({ skipAuth: true })",
                )
            ],
            resolve_name=_make_resolver({"ch.ts": chained_src}),
            framework=EXPRESS_SEMANTICS,
        ).status
        == AUTH_STATUS_PUBLIC
    )


def test_value_returning_helper_under_express_and_default_destructuring():
    """Plain value helpers under Express are not refusals; default/reassigned destructuring."""
    rate_limit_src = """
    export function guard(req, res, next) {
      const limited = isRateLimited(req);
      if (limited) return res.status(429).end();
      if (!req.user) return res.status(401).end();
      next();
    }
    export function isRateLimited(req) {
      return req.ip === "1.2.3.4";
    }
    """
    assert (
        resolve_guards(
            [GuardRef(name="guard", file_path="routes.ts")],
            resolve_name=_make_resolver({"rl.ts": rate_limit_src}),
            framework=EXPRESS_SEMANTICS,
        ).status
        == AUTH_STATUS_PROTECTED
    )

    disabled_src = """
    export function guard(req, res, next) {
      const disabled = isAuthDisabled();
      if (disabled) return next();
      if (!req.user) return res.status(401).end();
      next();
    }
    export function isAuthDisabled() {
      return config.disableAuth;
    }
    """
    res_dis = resolve_guards(
        [GuardRef(name="guard", file_path="routes.ts")],
        resolve_name=_make_resolver({"dis.ts": disabled_src}),
        framework=EXPRESS_SEMANTICS,
    )
    assert res_dis.status == AUTH_STATUS_NOT_DETERMINED
    assert res_dis.reason == AUTH_REASON_SETTING_DEPENDENT

    shorthand_default_src = """
    export function guard(req, res, next) {
      const { user = null } = req;
      if (!user) return res.status(401).end();
      next();
    }
    """
    assert (
        resolve_guards(
            [GuardRef(name="guard", file_path="routes.ts")],
            resolve_name=_make_resolver({"sd.ts": shorthand_default_src}),
            framework=EXPRESS_SEMANTICS,
        ).status
        == AUTH_STATUS_PROTECTED
    )

    assign_destr_src = """
    export function guard(req, res, next) {
      let user;
      ({ user } = req);
      if (!user) return res.status(401).end();
      next();
    }
    """
    assert (
        resolve_guards(
            [GuardRef(name="guard", file_path="routes.ts")],
            resolve_name=_make_resolver({"ad.ts": assign_destr_src}),
            framework=EXPRESS_SEMANTICS,
        ).status
        == AUTH_STATUS_PROTECTED
    )


def test_rhs_helper_throws_sends_and_unresolved_ar020():
    """AR020: RHS helper calls in declarations/assignments propagate throws, sends, and _UNRES."""
    decl_throw_src = """
    export function guard(req, res, next) {
      const user = requireUser(req);
      next();
    }
    export function requireUser(req) {
      if (!req.headers.authorization) {
        throw new UnauthorizedError("missing");
      }
      return { id: 1 };
    }
    """
    assert (
        resolve_guards(
            [GuardRef(name="guard", file_path="routes.ts")],
            resolve_name=_make_resolver({"dt.ts": decl_throw_src}),
            framework=EXPRESS_SEMANTICS,
        ).status
        == AUTH_STATUS_PROTECTED
    )

    caught_decl_src = """
    export function guard(req, res, next) {
      try {
        const user = requireUser(req);
      } catch (err) {
        // swallow
      }
      next();
    }
    export function requireUser(req) {
      if (!req.headers.authorization) {
        throw new UnauthorizedError("missing");
      }
      return { id: 1 };
    }
    """
    assert (
        resolve_guards(
            [GuardRef(name="guard", file_path="routes.ts")],
            resolve_name=_make_resolver({"cd.ts": caught_decl_src}),
            framework=EXPRESS_SEMANTICS,
        ).status
        == AUTH_STATUS_OPTIONAL
    )

    assign_throw_src = """
    export function guard(req, res, next) {
      req.user = requireUser(req);
      next();
    }
    export function requireUser(req) {
      if (!req.headers.authorization) {
        throw new UnauthorizedError("missing");
      }
      return { id: 1 };
    }
    """
    assert (
        resolve_guards(
            [GuardRef(name="guard", file_path="routes.ts")],
            resolve_name=_make_resolver({"at.ts": assign_throw_src}),
            framework=EXPRESS_SEMANTICS,
        ).status
        == AUTH_STATUS_PROTECTED
    )

    destr_throw_src = """
    export function guard(req, res, next) {
      const { user } = requireSession(req);
      next();
    }
    export function requireSession(req) {
      if (!req.session?.user) {
        throw new UnauthorizedError("no session");
      }
      return req.session;
    }
    """
    assert (
        resolve_guards(
            [GuardRef(name="guard", file_path="routes.ts")],
            resolve_name=_make_resolver({"destrt.ts": destr_throw_src}),
            framework=EXPRESS_SEMANTICS,
        ).status
        == AUTH_STATUS_PROTECTED
    )

    rhs_cycle_src = """
    export function guard(req, res, next) {
      const user = cycA(req);
      next();
    }
    export function cycA(req) {
      return cycB(req);
    }
    export function cycB(req) {
      return cycA(req);
    }
    """
    res_cyc = resolve_guards(
        [GuardRef(name="guard", file_path="routes.ts")],
        resolve_name=_make_resolver({"rc.ts": rhs_cycle_src}),
        framework=EXPRESS_SEMANTICS,
    )
    assert res_cyc.status == AUTH_STATUS_NOT_DETERMINED
    assert res_cyc.reason == AUTH_REASON_UNRESOLVED_GUARD

    rhs_send_src = """
    export function guard(req, res, next) {
      const ok = enforceOrSend(req, res);
      if (ok) next();
    }
    export function enforceOrSend(req, res) {
      if (!req.user) {
        res.status(401).end();
        return false;
      }
      return true;
    }
    """
    assert (
        resolve_guards(
            [GuardRef(name="guard", file_path="routes.ts")],
            resolve_name=_make_resolver({"rs.ts": rhs_send_src}),
            framework=EXPRESS_SEMANTICS,
        ).status
        == AUTH_STATUS_PROTECTED
    )


def test_refusal_helper_assignment_not_masked_by_id_or_setting_ar021():
    """AR021: Refusal-returning helper variable is not masked by id_vars or forced truthy."""
    always_err_src = """
    export function guard(req) {
      const err = checkAuthOrError(req);
      if (err) {
        return err;
      }
    }
    export function checkAuthOrError(req) {
      if (!req.headers.authorization) {
        return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
      }
      return null;
    }
    """
    assert (
        resolve_guards(
            [GuardRef(name="guard", file_path="routes.ts")],
            resolve_name=_make_resolver({"ae.ts": always_err_src}),
            framework=FASTIFY_HOOK_SEMANTICS,
        ).status
        == AUTH_STATUS_PROTECTED
    )

    setting_err_src = """
    export function guard(req, res, next) {
      const err = maybeAuthOrError(req);
      if (err) {
        return res.status(401).end();
      }
      next();
    }
    export function maybeAuthOrError(req) {
      if (settings.disableAuth) {
        return null;
      }
      if (!req.headers.authorization) {
        return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
      }
      return null;
    }
    """
    res_se = resolve_guards(
        [GuardRef(name="guard", file_path="routes.ts")],
        resolve_name=_make_resolver({"se.ts": setting_err_src}),
        framework=EXPRESS_SEMANTICS,
    )
    assert res_se.status == AUTH_STATUS_NOT_DETERMINED
    assert res_se.reason == AUTH_REASON_SETTING_DEPENDENT


def test_expression_body_curried_arrow_factories_ar022():
    """AR022: Expression-body curried arrow factories unwrap inner middleware cleanly."""
    curried_opt_src = """
    export const optionalAuth = (options) => (req, res, next) => {
      const token = req.headers.authorization;
      if (token) req.user = decode(token);
      next();
    };
    """
    assert (
        resolve_guards(
            [GuardRef(name="optionalAuth", file_path="routes.ts", call_text="optionalAuth()")],
            resolve_name=_make_resolver({"co.ts": curried_opt_src}),
            framework=EXPRESS_SEMANTICS,
        ).status
        == AUTH_STATUS_OPTIONAL
    )

    curried_skip_src = """
    export const makeGuard = (options) => (req, res, next) => {
      if (!options?.skipAuth && !req.user) {
        return res.status(401).end();
      }
      next();
    };
    """
    resolver = _make_resolver({"cs.ts": curried_skip_src})
    assert (
        resolve_guards(
            [
                GuardRef(
                    name="makeGuard",
                    file_path="routes.ts",
                    call_text="makeGuard({ skipAuth: true })",
                )
            ],
            resolve_name=resolver,
            framework=EXPRESS_SEMANTICS,
        ).status
        == AUTH_STATUS_PUBLIC
    )
    assert (
        resolve_guards(
            [GuardRef(name="makeGuard", file_path="routes.ts", call_text="makeGuard()")],
            resolve_name=resolver,
            framework=EXPRESS_SEMANTICS,
        ).status
        == AUTH_STATUS_PROTECTED
    )


def test_contract_edge_cases_reassignment_members_redirects_abort():
    """Self-reassignment, object members, NextResponse.redirect, abort(401), status override."""
    self_reassign_src = """
    export function guard(req, res, next) {
      let token = req.headers.authorization;
      token = token.replace("Bearer ", "");
      if (!token) return res.status(401).end();
      next();
    }
    """
    assert (
        resolve_guards(
            [GuardRef(name="guard", file_path="routes.ts")],
            resolve_name=_make_resolver({"sr.ts": self_reassign_src}),
            framework=EXPRESS_SEMANTICS,
        ).status
        == AUTH_STATUS_PROTECTED
    )

    obj_member_src = """
    export const auth = {
      required: (req, res, next) => {
        if (!req.user) return res.status(401).end();
        next();
      },
      optional: (req, res, next) => {
        if (req.headers.authorization) req.user = decode(req.headers.authorization);
        next();
      },
    };
    """

    def member_resolver(n: str, f: str) -> ResolvedTarget:
        return ResolvedTarget(kind="function", file_path="auth.ts", source=obj_member_src, symbol=n)

    assert (
        resolve_guards(
            [GuardRef(name="auth.required", file_path="routes.ts")],
            resolve_name=member_resolver,
            framework=EXPRESS_SEMANTICS,
        ).status
        == AUTH_STATUS_PROTECTED
    )
    assert (
        resolve_guards(
            [GuardRef(name="auth.optional", file_path="routes.ts")],
            resolve_name=member_resolver,
            framework=EXPRESS_SEMANTICS,
        ).status
        == AUTH_STATUS_OPTIONAL
    )

    next_redir_src = """
    export function middleware(req) {
      if (!req.headers.get("authorization")) {
        return NextResponse.redirect(new URL("/login", req.url));
      }
      return NextResponse.next();
    }
    """
    assert (
        resolve_guards(
            [GuardRef(name="middleware", file_path="routes.ts")],
            resolve_name=_make_resolver({"nr.ts": next_redir_src}),
            framework=FASTIFY_HOOK_SEMANTICS,
        ).status
        == AUTH_STATUS_PROTECTED
    )

    status_override_src = """
    export function guard(req, res, next) {
      if (!req.user) {
        res.status(401);
        res.status(200).json({ ok: true });
        return;
      }
      next();
    }
    """
    assert (
        resolve_guards(
            [GuardRef(name="guard", file_path="routes.ts")],
            resolve_name=_make_resolver({"so.ts": status_override_src}),
            framework=EXPRESS_SEMANTICS,
        ).status
        != AUTH_STATUS_PROTECTED
    )

    abort_src = """
    export function guard(req, res, next) {
      if (!req.user) {
        abort(401);
      }
      next();
    }
    """
    assert (
        resolve_guards(
            [GuardRef(name="guard", file_path="routes.ts")],
            resolve_name=_make_resolver({"ab.ts": abort_src}),
            framework=EXPRESS_SEMANTICS,
        ).status
        == AUTH_STATUS_PROTECTED
    )

    cond_cycle_src = """
    export function guard(req, res, next) {
      if (!cycCond(req)) return res.status(401).end();
      next();
    }
    export function cycCond(req) {
      return cycCond(req);
    }
    """
    res_cc = resolve_guards(
        [GuardRef(name="guard", file_path="routes.ts")],
        resolve_name=_make_resolver({"cc.ts": cond_cycle_src}),
        framework=EXPRESS_SEMANTICS,
    )
    assert res_cc.status == AUTH_STATUS_NOT_DETERMINED
    assert res_cc.reason == AUTH_REASON_UNRESOLVED_GUARD


def test_additional_contract_behaviors():
    """Condition throws, option !== false, statusCode, throw var, thunk call, custom reader."""
    cond_throw_src = """
    export function guard(req, res, next) {
      if (requireUser(req)) {
        next();
      }
    }
    export function requireUser(req) {
      if (!req.user) throw new UnauthorizedError("no user");
      return req.user;
    }
    """
    assert (
        resolve_guards(
            [GuardRef(name="guard", file_path="routes.ts")],
            resolve_name=_make_resolver({"ct.ts": cond_throw_src}),
            framework=EXPRESS_SEMANTICS,
        ).status
        == AUTH_STATUS_PROTECTED
    )

    opt_neq_false_src = """
    export function authorizer(options) {
      return (req, res, next) => {
        if (options?.required !== false && !req.user) {
          return res.status(401).end();
        }
        next();
      };
    }
    """
    opt_resolver = _make_resolver({"onf.ts": opt_neq_false_src})
    assert (
        resolve_guards(
            [GuardRef(name="authorizer", file_path="routes.ts", call_text="authorizer()")],
            resolve_name=opt_resolver,
            framework=EXPRESS_SEMANTICS,
        ).status
        == AUTH_STATUS_PROTECTED
    )
    assert (
        resolve_guards(
            [
                GuardRef(
                    name="authorizer",
                    file_path="routes.ts",
                    call_text="authorizer({ required: false })",
                )
            ],
            resolve_name=opt_resolver,
            framework=EXPRESS_SEMANTICS,
        ).status
        == AUTH_STATUS_PUBLIC
    )

    status_code_prop_src = """
    export function guard(req, res, next) {
      if (!req.user) {
        res.statusCode = 401;
        res.end();
        return;
      }
      next();
    }
    """
    assert (
        resolve_guards(
            [GuardRef(name="guard", file_path="routes.ts")],
            resolve_name=_make_resolver({"scp.ts": status_code_prop_src}),
            framework=EXPRESS_SEMANTICS,
        ).status
        == AUTH_STATUS_PROTECTED
    )

    throw_var_src = """
    export function guard(req, res, next) {
      if (!req.user) {
        const err = new UnauthorizedError("no user");
        throw err;
      }
      next();
    }
    """
    assert (
        resolve_guards(
            [GuardRef(name="guard", file_path="routes.ts")],
            resolve_name=_make_resolver({"tv.ts": throw_var_src}),
            framework=EXPRESS_SEMANTICS,
        ).status
        == AUTH_STATUS_PROTECTED
    )

    thunk_call_src = """
    export function guard(req) {
      let err;
      if (!req.headers.authorization) {
        err = () => NextResponse.json({ error: "Unauthorized" }, { status: 401 });
      }
      if (err) return err();
    }
    """
    assert (
        resolve_guards(
            [GuardRef(name="guard", file_path="routes.ts")],
            resolve_name=_make_resolver({"tc.ts": thunk_call_src}),
            framework=FASTIFY_HOOK_SEMANTICS,
        ).status
        == AUTH_STATUS_PROTECTED
    )

    nested_destr_src = """
    export function guard(req, res, next) {
      const { headers: { authorization } } = req;
      const { id } = req.user;
      if (!authorization || !id) return res.status(401).end();
      next();
    }
    """
    assert (
        resolve_guards(
            [GuardRef(name="guard", file_path="routes.ts")],
            resolve_name=_make_resolver({"nd.ts": nested_destr_src}),
            framework=EXPRESS_SEMANTICS,
        ).status
        == AUTH_STATUS_PROTECTED
    )

    assigned_send_src = """
    export function guard(req, res, next) {
      if (!req.user) {
        const r = res.status(401).json({ error: "Unauthorized" });
        return;
      }
      next();
    }
    """
    assert (
        resolve_guards(
            [GuardRef(name="guard", file_path="routes.ts")],
            resolve_name=_make_resolver({"as.ts": assigned_send_src}),
            framework=EXPRESS_SEMANTICS,
        ).status
        == AUTH_STATUS_PROTECTED
    )

    falloff_setting_src = """
    export function guard(req, res, next) {
      const err = maybeAuthOrError(req);
      if (err) return res.status(401).end();
      next();
    }
    export function maybeAuthOrError(req) {
      if (!settings.disableAuth && !req.headers.authorization) {
        return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
      }
    }
    """
    res_fs = resolve_guards(
        [GuardRef(name="guard", file_path="routes.ts")],
        resolve_name=_make_resolver({"fs.ts": falloff_setting_src}),
        framework=EXPRESS_SEMANTICS,
    )
    assert res_fs.status == AUTH_STATUS_NOT_DETERMINED
    assert res_fs.reason == AUTH_REASON_SETTING_DEPENDENT

    two_step_ret_src = """
    export function guard(req, res, next) {
      if (!req.user) {
        res.status(401);
        return res.json({ error: "Unauthorized" });
      }
      next();
    }
    """
    assert (
        resolve_guards(
            [GuardRef(name="guard", file_path="routes.ts")],
            resolve_name=_make_resolver({"tsr.ts": two_step_ret_src}),
            framework=EXPRESS_SEMANTICS,
        ).status
        == AUTH_STATUS_PROTECTED
    )

    class _StubReader:
        def analyze_function(self, target, guard, ctx, depth):
            ctx.files_read.append("stub.py")
            return (["refused_auth"], True)

    res_custom = resolve_guards(
        [GuardRef(name="pyGuard", file_path="views.py")],
        resolve_name=lambda n, f: ResolvedTarget(
            kind="function", file_path="stub.py", symbol="pyGuard"
        ),
        framework=EXPRESS_SEMANTICS,
        reader=_StubReader(),
    )
    assert res_custom.status == AUTH_STATUS_PROTECTED
    assert res_custom.auth_symbols == ["pyGuard"]
    assert res_custom.files_read == ["stub.py"]


def test_object_return_paths_and_key_shadowing_ar023():
    """Object returns keep mixed _CONT paths and do not match st.var_out by property key."""
    mixed_obj_src = """
    export function guard(req) {
      return {
        auth: req.headers.authorization,
        error: settings.disableAuth || req.headers.authorization
          ? null
          : NextResponse.json({ error: "unauth" }, { status: 401 }),
      };
    }
    """
    res_mixed = resolve_guards(
        [GuardRef(name="guard", file_path="routes.ts", in_handler=True)],
        resolve_name=_make_resolver({"mo.ts": mixed_obj_src}),
        framework=FASTIFY_HOOK_SEMANTICS,
    )
    assert res_mixed.status == AUTH_STATUS_NOT_DETERMINED
    assert res_mixed.reason == AUTH_REASON_SETTING_DEPENDENT

    helper_mixed_obj_src = """
    export function maybeAuthOrError(req) {
      if (!settings.disableAuth && !req.headers.authorization) {
        return NextResponse.json({ error: "unauth" }, { status: 401 });
      }
      return null;
    }
    export function guard(req) {
      return { error: maybeAuthOrError(req) };
    }
    """
    res_hm = resolve_guards(
        [GuardRef(name="guard", file_path="routes.ts", in_handler=True)],
        resolve_name=_make_resolver({"hm.ts": helper_mixed_obj_src}),
        framework=FASTIFY_HOOK_SEMANTICS,
    )
    assert res_hm.status == AUTH_STATUS_NOT_DETERMINED
    assert res_hm.reason == AUTH_REASON_SETTING_DEPENDENT

    key_shadow_src = """
    export function guard(req) {
      let error = () => Response.json({ error: "unauth" }, { status: 401 });
      const auth = req.headers.authorization;
      return { auth, error: null };
    }
    """
    res_ks = resolve_guards(
        [GuardRef(name="guard", file_path="routes.ts", in_handler=True)],
        resolve_name=_make_resolver({"ks.ts": key_shadow_src}),
        framework=FASTIFY_HOOK_SEMANTICS,
    )
    assert res_ks.status == AUTH_STATUS_OPTIONAL


def test_stmt_next_err_fallthrough_and_catch_binding_ar024_ar025():
    """Statement next(err) falls through to trailing next(); catch(err) binds auth_errs."""
    next_fallthrough_src = """
    export function guard(req, res, next) {
      if (!req.user) {
        next(new UnauthorizedError("no user"));
      }
      next();
    }
    """
    res_nf = resolve_guards(
        [GuardRef(name="guard", file_path="routes.ts")],
        resolve_name=_make_resolver({"nf.ts": next_fallthrough_src}),
        framework=EXPRESS_SEMANTICS,
    )
    assert res_nf.status == AUTH_STATUS_OPTIONAL

    catch_next_src = """
    export function guard(req, res, next) {
      try {
        if (!req.headers.authorization) throw new UnauthorizedError("missing");
        req.user = verify(req.headers.authorization);
      } catch (err) {
        return next(err);
      }
      next();
    }
    """
    assert (
        resolve_guards(
            [GuardRef(name="guard", file_path="routes.ts")],
            resolve_name=_make_resolver({"cn.ts": catch_next_src}),
            framework=EXPRESS_SEMANTICS,
        ).status
        == AUTH_STATUS_PROTECTED
    )

    catch_rethrow_src = """
    export async function guard(req, reply) {
      try {
        if (!req.headers.authorization) throw new UnauthorizedError("missing");
        req.user = verify(req.headers.authorization);
      } catch (err) {
        throw err;
      }
    }
    """
    assert (
        resolve_guards(
            [GuardRef(name="guard", file_path="routes.ts")],
            resolve_name=_make_resolver({"cr.ts": catch_rethrow_src}),
            framework=FASTIFY_HOOK_SEMANTICS,
        ).status
        == AUTH_STATUS_PROTECTED
    )


def test_id_helper_falsy_return_and_cond_helper_throw_ar026_ar027():
    """Falsy return from id helper yields id; call in cond invokes helper before short-circuit."""
    id_helper_src = """
    function getToken(req) {
      const h = req.headers.authorization;
      if (!h) return null;
      return h.slice(7);
    }
    export function guard(req, res, next) {
      const token = getToken(req);
      if (token === null) return res.status(401).end();
      next();
    }
    """
    assert (
        resolve_guards(
            [GuardRef(name="guard", file_path="routes.ts")],
            resolve_name=_make_resolver({"ih.ts": id_helper_src}),
            framework=EXPRESS_SEMANTICS,
        ).status
        == AUTH_STATUS_PROTECTED
    )

    cond_throw_with_id_arg_src = """
    function requireUser(req, authHeader) {
      if (!req.user) throw new UnauthorizedError("missing");
      return req.user;
    }
    export async function guard(req, reply) {
      if (requireUser(req, req.headers.authorization)) {
        req.ok = true;
      }
    }
    """
    assert (
        resolve_guards(
            [GuardRef(name="guard", file_path="routes.ts")],
            resolve_name=_make_resolver({"ctia.ts": cond_throw_with_id_arg_src}),
            framework=FASTIFY_HOOK_SEMANTICS,
        ).status
        == AUTH_STATUS_PROTECTED
    )

    cond_cycle_with_id_arg_src = """
    function cyc(u) {
      return cyc(u);
    }
    export async function guard(req, reply) {
      if (cyc(req.user)) {
        req.ok = true;
      }
    }
    """
    res_cc = resolve_guards(
        [GuardRef(name="guard", file_path="routes.ts")],
        resolve_name=_make_resolver({"cc.ts": cond_cycle_with_id_arg_src}),
        framework=FASTIFY_HOOK_SEMANTICS,
    )
    assert res_cc.status == AUTH_STATUS_NOT_DETERMINED
    assert res_cc.reason == AUTH_REASON_UNRESOLVED_GUARD


def test_option_prop_assigned_to_local_var_ar028():
    """Assigning options?.prop to a local variable propagates its known value and truthiness."""
    skip_var_src = """
    export function makeGuard(options) {
      return (req, res, next) => {
        const skip = options?.skipAuth;
        if (!skip && !req.user) return res.status(401).end();
        next();
      };
    }
    """
    skip_resolver = _make_resolver({"sv.ts": skip_var_src})
    assert (
        resolve_guards(
            [
                GuardRef(
                    name="makeGuard",
                    file_path="routes.ts",
                    call_text="makeGuard({ skipAuth: true })",
                )
            ],
            resolve_name=skip_resolver,
            framework=EXPRESS_SEMANTICS,
        ).status
        == AUTH_STATUS_PUBLIC
    )
    assert (
        resolve_guards(
            [GuardRef(name="makeGuard", file_path="routes.ts", call_text="makeGuard()")],
            resolve_name=skip_resolver,
            framework=EXPRESS_SEMANTICS,
        ).status
        == AUTH_STATUS_PROTECTED
    )

    req_var_src = """
    export function makeGuard(options) {
      return (req, res, next) => {
        const required = options?.required;
        if (!required) return next();
        if (!req.user) return res.status(401).end();
        next();
      };
    }
    """
    assert (
        resolve_guards(
            [
                GuardRef(
                    name="makeGuard",
                    file_path="routes.ts",
                    call_text="makeGuard({ required: true })",
                )
            ],
            resolve_name=_make_resolver({"rv.ts": req_var_src}),
            framework=EXPRESS_SEMANTICS,
        ).status
        == AUTH_STATUS_PROTECTED
    )


def test_stmt_next_no_args_terminates_path_ar029():
    """Statement next() (direct or via helper) terminates the block path before trailing 401."""
    setting_next_src = """
    export function apiAuth(req, res, next) {
      if (settings.disableAuth) {
        next();
      }
      if (!req.headers.authorization) return res.status(401).end();
      next();
    }
    """
    res_sn = resolve_guards(
        [GuardRef(name="apiAuth", file_path="routes.ts")],
        resolve_name=_make_resolver({"sn.ts": setting_next_src}),
        framework=EXPRESS_SEMANTICS,
    )
    assert res_sn.status == AUTH_STATUS_NOT_DETERMINED
    assert res_sn.reason == AUTH_REASON_SETTING_DEPENDENT

    id_next_src = """
    export function guard(req, res, next) {
      if (!req.user) {
        next();
      }
      return res.status(401).end();
    }
    """
    assert (
        resolve_guards(
            [GuardRef(name="guard", file_path="routes.ts")],
            resolve_name=_make_resolver({"in.ts": id_next_src}),
            framework=EXPRESS_SEMANTICS,
        ).status
        == AUTH_STATUS_OPTIONAL
    )

    helper_next_src = """
    function allowThrough(req, res, next) {
      next();
    }
    export function guard(req, res, next) {
      if (settings.disableAuth) {
        allowThrough(req, res, next);
      }
      if (!req.headers.authorization) return res.status(401).end();
      next();
    }
    """
    res_hn = resolve_guards(
        [GuardRef(name="guard", file_path="routes.ts")],
        resolve_name=_make_resolver({"hn.ts": helper_next_src}),
        framework=EXPRESS_SEMANTICS,
    )
    assert res_hn.status == AUTH_STATUS_NOT_DETERMINED
    assert res_hn.reason == AUTH_REASON_SETTING_DEPENDENT


def test_identity_passed_as_argument_ar030():
    """AR030: Identity args bind to helper params (reverts to public/optional if broken)."""
    ar030a_src = """
    export function guard(req, res, next) {
      const token = ext(req.headers.authorization);
      if (!token) return res.status(401).end();
      next();
    }
    function ext(raw) {
      if (!raw) return null;
      return raw.replace("Bearer ", "");
    }
    """
    assert (
        resolve_guards(
            [GuardRef(name="guard", file_path="routes.ts")],
            resolve_name=_make_resolver({"a30a.ts": ar030a_src}),
            framework=EXPRESS_SEMANTICS,
        ).status
        == AUTH_STATUS_PROTECTED
    )

    ar030b_src = """
    export function guard(req, res, next) {
      vt(req.headers.authorization);
      next();
    }
    function vt(token) {
      if (!token) throw new UnauthorizedError("x");
    }
    """
    assert (
        resolve_guards(
            [GuardRef(name="guard", file_path="routes.ts")],
            resolve_name=_make_resolver({"a30b.ts": ar030b_src}),
            framework=EXPRESS_SEMANTICS,
        ).status
        == AUTH_STATUS_PROTECTED
    )

    ar030c_src = """
    export async function guard(req, reply) {
      if (vt(req.headers.authorization)) {
        req.ok = true;
      }
    }
    function vt(token) {
      if (!token) throw new UnauthorizedError("x");
      return token;
    }
    """
    assert (
        resolve_guards(
            [GuardRef(name="guard", file_path="routes.ts")],
            resolve_name=_make_resolver({"a30c.ts": ar030c_src}),
            framework=FASTIFY_HOOK_SEMANTICS,
        ).status
        == AUTH_STATUS_PROTECTED
    )


def test_nested_helper_in_expression_ar031():
    """AR031: Nested helpers in expressions run (reverts to public if broken)."""
    ar031a_src = """
    export function guard(req, res, next) {
      const user = (await gs(req))?.user;
      if (!user) return res.status(401).end();
      next();
    }
    function gs(req) {
      return req.session?.user;
    }
    """
    assert (
        resolve_guards(
            [GuardRef(name="guard", file_path="routes.ts")],
            resolve_name=_make_resolver({"a31a.ts": ar031a_src}),
            framework=EXPRESS_SEMANTICS,
        ).status
        == AUTH_STATUS_PROTECTED
    )

    ar031b_src = """
    export function guard(req, res, next) {
      const token = gt(req) || "";
      if (!token) return res.status(401).end();
      next();
    }
    function gt(req) {
      return req.headers.authorization;
    }
    """
    assert (
        resolve_guards(
            [GuardRef(name="guard", file_path="routes.ts")],
            resolve_name=_make_resolver({"a31b.ts": ar031b_src}),
            framework=EXPRESS_SEMANTICS,
        ).status
        == AUTH_STATUS_PROTECTED
    )


def test_destructured_options_ar032():
    """AR032: Destructured options and defaults resolve (reverts to setting_dependent if broken)."""
    ar032a_src = """
    export function mk(options) {
      return (req, res, next) => {
        const { skipAuth } = options;
        if (!skipAuth && !req.user) return res.status(401).end();
        next();
      };
    }
    """
    assert (
        resolve_guards(
            [GuardRef(name="mk", file_path="routes.ts", call_text="mk({ skipAuth: true })")],
            resolve_name=_make_resolver({"a32a.ts": ar032a_src}),
            framework=EXPRESS_SEMANTICS,
        ).status
        == AUTH_STATUS_PUBLIC
    )

    ar032b_src = """
    export function mk(options) {
      return (req, res, next) => {
        const { required = true } = options;
        if (required && !req.user) return res.status(401).end();
        next();
      };
    }
    """
    assert (
        resolve_guards(
            [GuardRef(name="mk", file_path="routes.ts", call_text="mk()")],
            resolve_name=_make_resolver({"a32b.ts": ar032b_src}),
            framework=EXPRESS_SEMANTICS,
        ).status
        == AUTH_STATUS_PROTECTED
    )


def test_spec_departures_d1_to_d10():
    """Departures D1-D10 (N01-N35): reverts to false protected or false public if broken."""
    # D1 / N18: returned object without in_handler=True is not a refusal
    n18_src = """
    export async function guard(req, reply) {
      if (!req.user) return { error: Response.json({}, { status: 401 }) };
    }
    """
    assert (
        resolve_guards(
            [GuardRef(name="guard", file_path="routes.ts")],
            resolve_name=_make_resolver({"n18.ts": n18_src}),
            framework=FASTIFY_HOOK_SEMANTICS,
        ).status
        == AUTH_STATUS_OPTIONAL
    )

    # D2 / N06: setting-gated 403 + non-login redirect is not protected
    n06_src = """
    export function guard(req, res, next) {
      if (!settings.apiEnabled) return res.status(403).end();
      if (!req.user) return res.redirect("/home");
      next();
    }
    """
    res_n06 = resolve_guards(
        [GuardRef(name="guard", file_path="routes.ts")],
        resolve_name=_make_resolver({"n06.ts": n06_src}),
        framework=EXPRESS_SEMANTICS,
    )
    assert res_n06.status == AUTH_STATUS_NOT_DETERMINED
    assert res_n06.reason == AUTH_REASON_UNRESOLVED_GUARD

    # D3 / N03 & N04: switch and loops are Class C (never silently skipped)
    n03_src = """
    export function guard(req, res, next) {
      switch (settings.mode) {
        case "open":
          return next();
      }
      if (!req.user) return res.status(401).end();
      next();
    }
    """
    res_n03 = resolve_guards(
        [GuardRef(name="guard", file_path="routes.ts")],
        resolve_name=_make_resolver({"n03.ts": n03_src}),
        framework=EXPRESS_SEMANTICS,
    )
    assert res_n03.status == AUTH_STATUS_NOT_DETERMINED
    assert res_n03.reason == AUTH_REASON_UNRESOLVED_GUARD

    n04_src = """
    export function guard(req, res, next) {
      for (const p of settings.publicPaths) {
        if (req.path === p) return next();
      }
      if (!req.user) return res.status(401).end();
      next();
    }
    """
    res_n04 = resolve_guards(
        [GuardRef(name="guard", file_path="routes.ts")],
        resolve_name=_make_resolver({"n04.ts": n04_src}),
        framework=EXPRESS_SEMANTICS,
    )
    assert res_n04.status == AUTH_STATUS_NOT_DETERMINED
    assert res_n04.reason == AUTH_REASON_UNRESOLVED_GUARD

    # D4 / N09 & N26: opaque middleware call and new Promise callback are Class C
    n09_src = """
    export function guard(req, res, next) {
      thirdParty(req, res, next);
    }
    """
    res_n09 = resolve_guards(
        [GuardRef(name="guard", file_path="routes.ts")],
        resolve_name=_make_resolver({"n09.ts": n09_src}),
        framework=EXPRESS_SEMANTICS,
    )
    assert res_n09.status == AUTH_STATUS_NOT_DETERMINED
    assert res_n09.reason == AUTH_REASON_UNRESOLVED_GUARD

    n26_src = """
    export function guard(req, res, next) {
      return new Promise((resolve) => {
        if (!req.user) return res.status(401).end();
        next();
      });
    }
    """
    res_n26 = resolve_guards(
        [GuardRef(name="guard", file_path="routes.ts")],
        resolve_name=_make_resolver({"n26.ts": n26_src}),
        framework=EXPRESS_SEMANTICS,
    )
    assert res_n26.status == AUTH_STATUS_NOT_DETERMINED
    assert res_n26.reason == AUTH_REASON_UNRESOLVED_GUARD

    # D5 / N01, N02, N07, N21: identity follows values, not source regex
    n01_src = """
    export function guard(req, res, next) {
      const user = req.user || guestUser;
      if (!user) return res.status(401).end();
      next();
    }
    """
    res_n01 = resolve_guards(
        [GuardRef(name="guard", file_path="routes.ts")],
        resolve_name=_make_resolver({"n01.ts": n01_src}),
        framework=EXPRESS_SEMANTICS,
    )
    assert res_n01.status == AUTH_STATUS_NOT_DETERMINED
    assert res_n01.reason == AUTH_REASON_SETTING_DEPENDENT

    n02_src = """
    export function guard(req, res, next) {
      const anon = !req.user;
      if (anon) return next();
      return res.status(401).end();
    }
    """
    assert (
        resolve_guards(
            [GuardRef(name="guard", file_path="routes.ts")],
            resolve_name=_make_resolver({"n02.ts": n02_src}),
            framework=EXPRESS_SEMANTICS,
        ).status
        == AUTH_STATUS_OPTIONAL
    )

    n07_src = """
    export function guard(req, res, next) {
      if (!req.user) {
        req.user = guestUser;
      }
      if (!req.user) return res.status(401).end();
      next();
    }
    """
    res_n07 = resolve_guards(
        [GuardRef(name="guard", file_path="routes.ts")],
        resolve_name=_make_resolver({"n07.ts": n07_src}),
        framework=EXPRESS_SEMANTICS,
    )
    assert res_n07.status == AUTH_STATUS_NOT_DETERMINED
    assert res_n07.reason == AUTH_REASON_SETTING_DEPENDENT

    n21_src = """
    export function guard(req, res, next) {
      if (check("req.user missing")) return res.status(400).end();
      next();
    }
    """
    assert (
        resolve_guards(
            [GuardRef(name="guard", file_path="routes.ts")],
            resolve_name=_make_resolver({"n21.ts": n21_src}),
            framework=EXPRESS_SEMANTICS,
        ).status
        == AUTH_STATUS_PUBLIC
    )

    # D6 / N05: reply.code(401) without send does not refuse
    n05_src = """
    export async function guard(req, reply) {
      if (!req.headers.authorization) {
        reply.code(401);
      }
    }
    """
    assert (
        resolve_guards(
            [GuardRef(name="guard", file_path="routes.ts")],
            resolve_name=_make_resolver({"n05.ts": n05_src}),
            framework=FASTIFY_HOOK_SEMANTICS,
        ).status
        == AUTH_STATUS_OPTIONAL
    )

    # D7 / N33 & N17: finally is Class C; throwing unread verifier in try is not_determined
    n33_src = """
    export function guard(req, res, next) {
      try {
        if (!req.user) return res.status(401).end();
      } finally {
        next();
      }
    }
    """
    res_n33 = resolve_guards(
        [GuardRef(name="guard", file_path="routes.ts")],
        resolve_name=_make_resolver({"n33.ts": n33_src}),
        framework=EXPRESS_SEMANTICS,
    )
    assert res_n33.status == AUTH_STATUS_NOT_DETERMINED
    assert res_n33.reason == AUTH_REASON_UNRESOLVED_GUARD

    n17_src = """
    export function guard(req, res, next) {
      try {
        req.user = verify(req.headers.authorization);
        next();
      } catch (e) {
        res.status(401).end();
      }
    }
    """
    assert (
        resolve_guards(
            [GuardRef(name="guard", file_path="routes.ts")],
            resolve_name=_make_resolver({"n17.ts": n17_src}),
            framework=EXPRESS_SEMANTICS,
        ).status
        == AUTH_STATUS_NOT_DETERMINED
    )

    # D8 / N14 & N20: const guard = mk(...) and factory with setup statements
    n14_src = """
    export const requireAuth = mk({ required: true });
    function mk(o) {
      return (req, res, next) => {
        if (o.required && !req.user) return res.status(401).end();
        next();
      };
    }
    """
    assert (
        resolve_guards(
            [GuardRef(name="requireAuth", file_path="routes.ts")],
            resolve_name=_make_resolver({"n14.ts": n14_src}),
            framework=EXPRESS_SEMANTICS,
        ).status
        == AUTH_STATUS_PROTECTED
    )

    n20_src = """
    export function mk(options) {
      const skip = options.skipAuth;
      return (req, res, next) => {
        if (!skip && !req.user) return res.status(401).end();
        next();
      };
    }
    """
    assert (
        resolve_guards(
            [GuardRef(name="mk", file_path="routes.ts", call_text="mk({ skipAuth: true })")],
            resolve_name=_make_resolver({"n20.ts": n20_src}),
            framework=EXPRESS_SEMANTICS,
        ).status
        == AUTH_STATUS_PUBLIC
    )

    # D10 / N19 & N30: ValidationError('author...') and redirect('/author') are not auth refusals
    n19_src = """
    export function guard(req, res, next) {
      if (!req.user) throw new ValidationError("author field error");
      next();
    }
    """
    res_n19 = resolve_guards(
        [GuardRef(name="guard", file_path="routes.ts")],
        resolve_name=_make_resolver({"n19.ts": n19_src}),
        framework=EXPRESS_SEMANTICS,
    )
    assert res_n19.status == AUTH_STATUS_NOT_DETERMINED
    assert res_n19.reason == AUTH_REASON_UNRESOLVED_GUARD

    n30_src = """
    export function guard(req, res, next) {
      if (!req.user) return res.redirect("/author");
      next();
    }
    """
    res_n30 = resolve_guards(
        [GuardRef(name="guard", file_path="routes.ts")],
        resolve_name=_make_resolver({"n30.ts": n30_src}),
        framework=EXPRESS_SEMANTICS,
    )
    assert res_n30.status == AUTH_STATUS_NOT_DETERMINED
    assert res_n30.reason == AUTH_REASON_UNRESOLVED_GUARD

    # Rule 5 / N10, N34, N35, N28, F16: unread req/cookie -> not_determined; body -> public
    n10_src = """
    export function guard(req, res, next) {
      const user = loadUser(req);
      if (!user) return res.status(401).end();
      next();
    }
    """
    res_n10 = resolve_guards(
        [GuardRef(name="guard", file_path="routes.ts")],
        resolve_name=_make_resolver({"n10.ts": n10_src}),
        framework=EXPRESS_SEMANTICS,
    )
    assert res_n10.status == AUTH_STATUS_NOT_DETERMINED
    assert res_n10.reason == AUTH_REASON_UNRESOLVED_GUARD

    n34_src = """
    export function guard(req, res, next) {
      if (!req.isAuthenticated()) return res.status(401).end();
      next();
    }
    """
    res_n34 = resolve_guards(
        [GuardRef(name="guard", file_path="routes.ts")],
        resolve_name=_make_resolver({"n34.ts": n34_src}),
        framework=EXPRESS_SEMANTICS,
    )
    assert res_n34.status == AUTH_STATUS_NOT_DETERMINED
    assert res_n34.reason == AUTH_REASON_UNRESOLVED_GUARD

    n35_src = """
    export function guard(req, res, next) {
      if (!req.cookies.token) return res.status(401).end();
      next();
    }
    """
    res_n35 = resolve_guards(
        [GuardRef(name="guard", file_path="routes.ts")],
        resolve_name=_make_resolver({"n35.ts": n35_src}),
        framework=EXPRESS_SEMANTICS,
    )
    assert res_n35.status == AUTH_STATUS_NOT_DETERMINED
    assert res_n35.reason == AUTH_REASON_UNRESOLVED_GUARD

    n28_src = """
    export function guard(req, res, next) {
      if (!req.user) return deny(res);
      next();
    }
    function deny(r) {
      return r.status(401).end();
    }
    """
    assert (
        resolve_guards(
            [GuardRef(name="guard", file_path="routes.ts")],
            resolve_name=_make_resolver({"n28.ts": n28_src}),
            framework=EXPRESS_SEMANTICS,
        ).status
        == AUTH_STATUS_PROTECTED
    )

    f16_src = """
    export function guard(req, res, next) {
      if (!check(req.body.email, req.body.password)) return res.sendStatus(401);
      next();
    }
    """
    assert (
        resolve_guards(
            [GuardRef(name="guard", file_path="routes.ts")],
            resolve_name=_make_resolver({"f16.ts": f16_src}),
            framework=EXPRESS_SEMANTICS,
        ).status
        == AUTH_STATUS_PUBLIC
    )


def test_neon_change_1_nullish_coalescing():
    """Neon #1 (D01, D01b): ?? uses nullish semantics (reverts to false ?? true == true)."""
    d01_src = """
    export function makeGuard(options) {
      return (req, res, next) => {
        const required = options?.required ?? true;
        if (required && !req.user) return res.status(401).end();
        next();
      };
    }
    """
    assert (
        resolve_guards(
            [
                GuardRef(
                    name="makeGuard",
                    file_path="routes.ts",
                    call_text="makeGuard({ required: false })",
                )
            ],
            resolve_name=_make_resolver({"d01.ts": d01_src}),
            framework=EXPRESS_SEMANTICS,
        ).status
        == AUTH_STATUS_PUBLIC
    )

    d01b_src = """
    export function makeGuard(options) {
      return (req, res, next) => {
        const skip = options?.skipAuth ?? true;
        if (!skip && !req.user) return res.status(401).end();
        next();
      };
    }
    """
    assert (
        resolve_guards(
            [
                GuardRef(
                    name="makeGuard",
                    file_path="routes.ts",
                    call_text="makeGuard({ skipAuth: false })",
                )
            ],
            resolve_name=_make_resolver({"d01b.ts": d01b_src}),
            framework=EXPRESS_SEMANTICS,
        ).status
        == AUTH_STATUS_PROTECTED
    )


def test_neon_change_2_compare_false_and_cmp_rhs():
    """Neon #2 (D02a-c): === false and RHS CMP are unresolved (reverts to false protected)."""
    for name, body in (
        ("d02a.ts", "if (req.user === false) return res.status(401).end(); next();"),
        ("d02b.ts", "if (req.user !== false) return next(); return res.status(401).end();"),
        (
            "d02c.ts",
            "if (false === (req.user?.role === 'admin')) return res.status(401).end(); next();",
        ),
    ):
        src = f"export function guard(req, res, next) {{ {body} }}"
        res = resolve_guards(
            [GuardRef(name="guard", file_path="routes.ts")],
            resolve_name=_make_resolver({name: src}),
            framework=EXPRESS_SEMANTICS,
        )
        assert res.status == AUTH_STATUS_NOT_DETERMINED
        assert res.reason == AUTH_REASON_UNRESOLVED_GUARD


def test_neon_change_3_res_props_and_locals_user():
    """Neon #3 (D03a-c): res.* forks and res.locals.user mutation clears ID."""
    d03a_src = """
    export function guard(req, res, next) {
      if (res.locals.requireAuth) {
        if (!req.user) return res.status(401).end();
      }
      next();
    }
    """
    res_a = resolve_guards(
        [GuardRef(name="guard", file_path="routes.ts")],
        resolve_name=_make_resolver({"d03a.ts": d03a_src}),
        framework=EXPRESS_SEMANTICS,
    )
    assert res_a.status == AUTH_STATUS_NOT_DETERMINED
    assert res_a.reason == AUTH_REASON_SETTING_DEPENDENT

    d03b_src = """
    export function guard(req, res, next) {
      if (res.headersSent) return next();
      if (!req.user) return res.status(401).end();
      next();
    }
    """
    res_b = resolve_guards(
        [GuardRef(name="guard", file_path="routes.ts")],
        resolve_name=_make_resolver({"d03b.ts": d03b_src}),
        framework=EXPRESS_SEMANTICS,
    )
    assert res_b.status == AUTH_STATUS_NOT_DETERMINED
    assert res_b.reason == AUTH_REASON_SETTING_DEPENDENT

    d03c_src = """
    export function guard(req, res, next) {
      if (!res.locals.user) {
        res.locals.user = guestUser;
      }
      if (!res.locals.user) return res.status(401).end();
      next();
    }
    """
    res_c = resolve_guards(
        [GuardRef(name="guard", file_path="routes.ts")],
        resolve_name=_make_resolver({"d03c.ts": d03c_src}),
        framework=EXPRESS_SEMANTICS,
    )
    assert res_c.status == AUTH_STATUS_NOT_DETERMINED
    assert res_c.reason == AUTH_REASON_SETTING_DEPENDENT


def test_neon_change_4_spread_and_computed_object_props():
    """Neon #4 (D04d, T17): spread or computed key invalidates earlier literal keys."""
    req_src = """
    export function mk(o) {
      return (req, res, next) => {
        if (o?.required && !req.user) return res.status(401).end();
        next();
      };
    }
    """
    for call in ("mk({ required: true, ...base })", "mk({ required: true, [k]: false })"):
        res = resolve_guards(
            [GuardRef(name="mk", file_path="routes.ts", call_text=call)],
            resolve_name=_make_resolver({"d04d.ts": req_src}),
            framework=EXPRESS_SEMANTICS,
        )
        assert res.status == AUTH_STATUS_NOT_DETERMINED
        assert res.reason == AUTH_REASON_SETTING_DEPENDENT

    skip_src = """
    export function mk(o) {
      return (req, res, next) => {
        if (!o?.skipAuth && !req.user) return res.status(401).end();
        next();
      };
    }
    """
    res_t17 = resolve_guards(
        [GuardRef(name="mk", file_path="routes.ts", call_text="mk({ skipAuth: true, ...base })")],
        resolve_name=_make_resolver({"t17.ts": skip_src}),
        framework=EXPRESS_SEMANTICS,
    )
    assert res_t17.status == AUTH_STATUS_NOT_DETERMINED
    assert res_t17.reason == AUTH_REASON_SETTING_DEPENDENT

    # Key after spread still wins
    res_after = resolve_guards(
        [GuardRef(name="mk", file_path="routes.ts", call_text="mk({ ...base, skipAuth: true })")],
        resolve_name=_make_resolver({"t17b.ts": skip_src}),
        framework=EXPRESS_SEMANTICS,
    )
    assert res_after.status == AUTH_STATUS_PUBLIC


def test_neon_change_5_block_and_catch_scoping():
    """Neon #5 (D05a, D05b): block const/let and catch param do not clobber outer scope."""
    d05a_src = """
    export function guard(req, res, next) {
      let allow = config.open;
      {
        const allow = req.user;
        log(allow);
      }
      if (!allow) return res.status(401).end();
      next();
    }
    """
    res_a = resolve_guards(
        [GuardRef(name="guard", file_path="routes.ts")],
        resolve_name=_make_resolver({"d05a.ts": d05a_src}),
        framework=EXPRESS_SEMANTICS,
    )
    assert res_a.status == AUTH_STATUS_NOT_DETERMINED

    d05b_src = """
    export function guard(req, res, next) {
      const user = req.user;
      try {
        if (!user) throw new Error("x");
      } catch (user) {}
      if (!user) return res.status(401).end();
      next();
    }
    """
    assert (
        resolve_guards(
            [GuardRef(name="guard", file_path="routes.ts")],
            resolve_name=_make_resolver({"d05b.ts": d05b_src}),
            framework=EXPRESS_SEMANTICS,
        ).status
        == AUTH_STATUS_PROTECTED
    )


def test_neon_change_6_update_expression_invalidates_literal():
    """Neon #6 (D06): count++ invalidates stale literal (reverts to false protected)."""
    d06_src = """
    export function guard(req, res, next) {
      let count = 0;
      if (!req.user) count++;
      if (count === 0) return res.status(401).end();
      next();
    }
    """
    res = resolve_guards(
        [GuardRef(name="guard", file_path="routes.ts")],
        resolve_name=_make_resolver({"d06.ts": d06_src}),
        framework=EXPRESS_SEMANTICS,
    )
    assert res.status != AUTH_STATUS_PROTECTED


def test_neon_change_7_cmp_without_continue_is_unresolved():
    """Neon #7 (D07, N22, N23): mixed {refuse, stop} under CMP is unresolved; N22/N23 protected."""
    d07_src = """
    export function guard(req, res, next) {
      if (req.headers.authorization === "Bearer banned") return res.status(403).end();
      return res.status(400).end();
    }
    """
    res_d07 = resolve_guards(
        [GuardRef(name="guard", file_path="routes.ts")],
        resolve_name=_make_resolver({"d07.ts": d07_src}),
        framework=EXPRESS_SEMANTICS,
    )
    assert res_d07.status == AUTH_STATUS_NOT_DETERMINED
    assert res_d07.reason == AUTH_REASON_UNRESOLVED_GUARD

    n22_src = """
    export function guard(req, res, next) {
      if (!req.user) return res.status(401).end();
      if (req.user.role !== "admin") return res.status(403).end();
      next();
    }
    """
    assert (
        resolve_guards(
            [GuardRef(name="guard", file_path="routes.ts")],
            resolve_name=_make_resolver({"n22.ts": n22_src}),
            framework=EXPRESS_SEMANTICS,
        ).status
        == AUTH_STATUS_PROTECTED
    )

    n23_src = """
    export function guard(req, res, next) {
      const t = req.headers.authorization;
      if (typeof t !== "string") return res.status(401).end();
      if (!t) return res.status(401).end();
      next();
    }
    """
    assert (
        resolve_guards(
            [GuardRef(name="guard", file_path="routes.ts")],
            resolve_name=_make_resolver({"n23.ts": n23_src}),
            framework=EXPRESS_SEMANTICS,
        ).status
        == AUTH_STATUS_PROTECTED
    )


def test_neon_change_8_unread_cookie_session_and_try_verify():
    """Neon #8 (D08a-f): unread session/cookie checks fail closed; CSRF stays public."""
    cases = {
        "d08a.ts": """
            export async function guard(req, res, next) {
              try {
                req.user = await verifySession(req);
                next();
              } catch (err) {
                return res.status(401).end();
              }
            }
        """,
        "d08b.ts": (
            "export function guard(req, res, next) {"
            " if (!req.headers.cookie) return res.status(401).end(); next(); }"
        ),
        "d08c.ts": (
            "export function guard(req, res, next) {"
            " if (!verifyCookie(req.cookies.token)) return res.status(401).end(); next(); }"
        ),
        "d08d.ts": (
            "export function guard(req, res, next) {"
            " const u = loadUser(req); if (!isValid(u)) return res.status(401).end(); next(); }"
        ),
        "d08e.ts": (
            "export function guard(req, res, next) {"
            " if (!req.session?.user_id) return res.status(401).end(); next(); }"
        ),
        "d08f.ts": (
            "export function guard(req, res, next) {"
            " if (!req.session.isAuthenticated()) return res.status(401).end(); next(); }"
        ),
    }
    for fp, src in cases.items():
        res = resolve_guards(
            [GuardRef(name="guard", file_path="routes.ts")],
            resolve_name=_make_resolver({fp: src}),
            framework=EXPRESS_SEMANTICS,
        )
        assert res.status == AUTH_STATUS_NOT_DETERMINED, fp
        assert res.reason == AUTH_REASON_UNRESOLVED_GUARD, fp

    # Session/cookie CSRF checks remain public
    csrf_sess = """
    export function guard(req, res, next) {
      if (!req.session.csrfToken) return res.status(403).end();
      next();
    }
    """
    assert (
        resolve_guards(
            [GuardRef(name="guard", file_path="routes.ts")],
            resolve_name=_make_resolver({"cs.ts": csrf_sess}),
            framework=EXPRESS_SEMANTICS,
        ).status
        == AUTH_STATUS_PUBLIC
    )


def test_neon_change_9_library_files_read_and_reader_isolation():
    """Neon #9 (T07): library target records file_path and does not call language reader."""
    reader_called = False

    class _PyReader:
        def analyze_function(self, target, guard, ctx, depth):
            nonlocal reader_called
            reader_called = True
            return (["continue"], False)

    res = resolve_guards(
        [GuardRef(name="jwtGuard", file_path="routes.ts")],
        resolve_name=lambda n, f: ResolvedTarget(
            kind="library",
            library_name="express-jwt",
            file_path="mw/jwt.ts",
        ),
        framework=EXPRESS_SEMANTICS,
        reader=_PyReader(),
    )
    assert res.files_read == ["mw/jwt.ts"]
    assert not reader_called
    assert res.status == AUTH_STATUS_NOT_DETERMINED
    assert res.reason == AUTH_REASON_UNRESOLVED_GUARD


def test_neon_change_10_spread_args_and_rest_params_fail_closed():
    """Neon #10 (D10): (...args) => requireAuth(...args) fails closed (reverts to public)."""
    d10_src = """
    export const guard = (...args) => requireAuth(...args);
    export async function requireAuth(req, reply) {
      if (!req.user) return reply.code(401).send();
    }
    """
    res = resolve_guards(
        [GuardRef(name="guard", file_path="routes.ts")],
        resolve_name=_make_resolver({"d10.ts": d10_src}),
        framework=FASTIFY_HOOK_SEMANTICS,
    )
    assert res.status == AUTH_STATUS_NOT_DETERMINED
    assert res.reason == AUTH_REASON_UNRESOLVED_GUARD


def test_neon_change_11_in_handler_nonstandard_req_arg():
    """Neon #11 (D11): in_handler checkAuth(r) binds req (reverts to public if shadowed)."""
    d11_src = """
    export function checkAuth(request) {
      if (!request.headers.get("authorization")) {
        return { error: () => Response.json({}, { status: 401 }) };
      }
      return { ok: true };
    }
    """
    resolver = _make_resolver({"d11.ts": d11_src})
    for call in ("checkAuth(r)", "checkAuth(event.request)"):
        res = resolve_guards(
            [GuardRef(name="checkAuth", file_path="route.ts", call_text=call, in_handler=True)],
            resolve_name=resolver,
            framework=FASTIFY_HOOK_SEMANTICS,
        )
        assert res.status == AUTH_STATUS_PROTECTED, call


def test_neon_change_12_in_handler_object_resp_priority():
    """Neon #12 (D12): refusal property wins over earlier NextResponse.next()."""
    d12_src = """
    export function check(req) {
      if (!req.user) {
        return { ok: NextResponse.next(), error: Response.json({}, { status: 401 }) };
      }
      return { ok: NextResponse.next() };
    }
    """
    res = resolve_guards(
        [GuardRef(name="check", file_path="route.ts", in_handler=True)],
        resolve_name=_make_resolver({"d12.ts": d12_src}),
        framework=FASTIFY_HOOK_SEMANTICS,
    )
    assert res.status == AUTH_STATUS_PROTECTED


def test_dynamic_header_subscript_and_path_cap_time_bound():
    """Neon Risk #4 (T18) and path-cap time bound: computed header and 18 ifs cap cleanly."""
    import time

    t18_src = """
    export function guard(req, res, next) {
      const h = "authorization";
      if (!req.headers[h]) return res.status(401).end();
      next();
    }
    """
    assert (
        resolve_guards(
            [GuardRef(name="guard", file_path="routes.ts")],
            resolve_name=_make_resolver({"t18.ts": t18_src}),
            framework=EXPRESS_SEMANTICS,
        ).status
        == AUTH_STATUS_PROTECTED
    )

    ifs = "\n".join(f"  if (cfg.flag{i}) log({i});" for i in range(18))
    many_ifs_src = (
        f"export function guard(req, res, next) {{\n{ifs}\n"
        "  if (!req.user) return res.status(401).end();\n"
        "  next();\n}\n"
    )
    t0 = time.monotonic()
    res = resolve_guards(
        [GuardRef(name="guard", file_path="routes.ts")],
        resolve_name=_make_resolver({"many.ts": many_ifs_src}),
        framework=EXPRESS_SEMANTICS,
    )
    elapsed = time.monotonic() - t0
    assert elapsed < 2.0
    assert res.status == AUTH_STATUS_NOT_DETERMINED
    assert res.reason == AUTH_REASON_UNRESOLVED_GUARD


def test_appendix_b_additional_probes():
    """Appendix B probes (N08, N24, N25, N27, N31, N32, F06-F22): guards against regressions."""
    cases = [
        (
            "n08.ts",
            "export function guard(req, res, next) {"
            " jwt.verify(req.headers.authorization, secret, (err, user) => {"
            " if (err) return res.sendStatus(401); req.user = user; next(); }); }",
            EXPRESS_SEMANTICS,
            AUTH_STATUS_NOT_DETERMINED,
        ),
        (
            "n24.ts",
            "export function guard(req, res, next) {"
            " if (req.user.id !== req.session.user.id) return res.status(403).end(); next(); }",
            EXPRESS_SEMANTICS,
            AUTH_STATUS_NOT_DETERMINED,
        ),
        (
            "n25.ts",
            "export function guard(req, reply) {"
            " if (!req.user) return Promise.reject(new UnauthorizedError('x')); }",
            FASTIFY_HOOK_SEMANTICS,
            AUTH_STATUS_NOT_DETERMINED,
        ),
        (
            "n27.ts",
            "export function guard(request, response, done) {"
            " if (!request.user) return response.status(401).end(); done(); }",
            EXPRESS_SEMANTICS,
            AUTH_STATUS_PROTECTED,
        ),
        (
            "n31.ts",
            "export function guard(req, res, next) {"
            " try { req.user = verify(req.headers.authorization); }"
            " catch (e) { req.user = null; } next(); }",
            EXPRESS_SEMANTICS,
            AUTH_STATUS_OPTIONAL,
        ),
        (
            "n32.ts",
            "export function guard(req, res, next) {"
            " const k = req.headers['x-api-key'] || '';"
            " if (k.length !== 32) return res.status(401).end(); next(); }",
            EXPRESS_SEMANTICS,
            AUTH_STATUS_PROTECTED,
        ),
        (
            "f06.ts",
            "export function guard(req, res, next) { next(); if (!req.user) res.sendStatus(401); }",
            EXPRESS_SEMANTICS,
            AUTH_STATUS_PUBLIC,
        ),
        (
            "f08.ts",
            "export function guard(req, res, next) {"
            " if (!req.user) setTimeout(() => res.sendStatus(401)); next(); }",
            EXPRESS_SEMANTICS,
            AUTH_STATUS_NOT_DETERMINED,
        ),
        (
            "f09.ts",
            "export function guard(req, res, next) {"
            " req.user ||= guest; if (!req.user) return res.sendStatus(401); next(); }",
            EXPRESS_SEMANTICS,
            AUTH_STATUS_NOT_DETERMINED,
        ),
        (
            "f13.ts",
            "export function guard(req, res, next) {"
            " res.on('finish', () => log(res.statusCode)); next(); }",
            EXPRESS_SEMANTICS,
            AUTH_STATUS_PUBLIC,
        ),
        (
            "f17.ts",
            "export function guard(req, res, next) {"
            " try { next(); } catch (e) { res.sendStatus(401); }"
            " if (!req.user) log('anon'); }",
            EXPRESS_SEMANTICS,
            AUTH_STATUS_PUBLIC,
        ),
        (
            "f18.ts",
            "export function guard(req, res, next) {"
            " load(req.headers.authorization).then(u => { req.user = u; next(); }); }",
            EXPRESS_SEMANTICS,
            AUTH_STATUS_NOT_DETERMINED,
        ),
        (
            "f19.ts",
            "export function guard(req, res, next) {"
            " const u = req.user; if (!u && true) { return next(); } res.sendStatus(401); }",
            EXPRESS_SEMANTICS,
            AUTH_STATUS_OPTIONAL,
        ),
        (
            "f20.ts",
            "export function guard(req, res, next) {"
            " return req.user ? next() : res.status(401).json({}); }",
            EXPRESS_SEMANTICS,
            AUTH_STATUS_PROTECTED,
        ),
        (
            "f21.ts",
            "export function guard(req, res, next) {"
            " if (false) return res.sendStatus(401); if (req.user) log(req.user); next(); }",
            EXPRESS_SEMANTICS,
            AUTH_STATUS_OPTIONAL,
        ),
        (
            "f22.ts",
            "export function guard(req, res, next) {"
            " const go = next; if (!req.user) return go(); res.sendStatus(401); }",
            EXPRESS_SEMANTICS,
            AUTH_STATUS_OPTIONAL,
        ),
    ]
    for fp, src, fw, expected in cases:
        res = resolve_guards(
            [GuardRef(name="guard", file_path="routes.ts")],
            resolve_name=_make_resolver({fp: src}),
            framework=fw,
        )
        assert res.status == expected, fp


def test_cmp_after_unrelated_branch_preserves_outcome():
    """Unrelated earlier branches must not make an agreeing CMP branch unresolved."""
    protected_src = """
    export function guard(req, res, next) {
      if (req.method === "OPTIONS") return res.status(204).end();
      const t = req.headers.authorization;
      if (typeof t !== "string") return res.status(401).end();
      if (!t) return res.status(401).end();
      next();
    }
    """
    res_prot = resolve_guards(
        [GuardRef(name="guard", file_path="routes.ts")],
        resolve_name=_make_resolver({"cmp_prot.ts": protected_src}),
        framework=EXPRESS_SEMANTICS,
    )
    assert res_prot.status == AUTH_STATUS_PROTECTED
    assert res_prot.auth_symbols == ["guard"]

    setting_src = """
    export function guard(req, res, next) {
      if (settings.disableAuth) return next();
      const t = req.headers.authorization;
      if (typeof t !== "string") return res.status(401).end();
      if (!t) return res.status(401).end();
      next();
    }
    """
    res_setting = resolve_guards(
        [GuardRef(name="guard", file_path="routes.ts")],
        resolve_name=_make_resolver({"cmp_set.ts": setting_src}),
        framework=EXPRESS_SEMANTICS,
    )
    assert res_setting.status == AUTH_STATUS_NOT_DETERMINED
    assert res_setting.reason == AUTH_REASON_SETTING_DEPENDENT

    disagree_src = """
    export function guard(req, res, next) {
      const t = req.headers.authorization;
      if (t === "secret") return next();
      return res.status(401).end();
    }
    """
    res_disagree = resolve_guards(
        [GuardRef(name="guard", file_path="routes.ts")],
        resolve_name=_make_resolver({"cmp_disagree.ts": disagree_src}),
        framework=EXPRESS_SEMANTICS,
    )
    assert res_disagree.status == AUTH_STATUS_NOT_DETERMINED
    assert res_disagree.reason == AUTH_REASON_UNRESOLVED_GUARD


def test_helper_resolved_without_symbol_defaults_to_call_name():
    """A helper ResolvedTarget(kind='function', symbol=None) defaults symbol to the call name."""
    guard_src = """
    export function guard(req, res, next) {
      if (!req.user) {
        return sendUnauthorized(res);
      }
      next();
    }
    """
    helper_src = """
    export function sendUnauthorized(res) {
      return res.status(401).json({ error: "Unauthorized" });
    }
    """

    def resolve_without_symbol(name: str, from_file: str) -> ResolvedTarget | None:
        if name == "guard":
            return ResolvedTarget(kind="function", file_path="guard.ts", source=guard_src)
        if name == "sendUnauthorized":
            return ResolvedTarget(kind="function", file_path="helper.ts", source=helper_src)
        return None

    res = resolve_guards(
        [GuardRef(name="guard", file_path="routes.ts")],
        resolve_name=resolve_without_symbol,
        framework=EXPRESS_SEMANTICS,
    )
    assert res.status == AUTH_STATUS_PROTECTED
    assert res.auth_symbols == ["guard"]


NOT_REFUSED = [
    "!JSON.stringify({ u: req.user })",
    "!Object.keys({ u: req.user })",
    "!Array.of(req.user)",
    "!String(req.user)",
    "req.user === null",
    "!(req.user || \"''\")",
    "req.user?.length === 0",
    "req.headers.authorization?.trim().length === 0",
    "lookup(req.user)?.length === 0",
    "!new Boolean(req.user)",
    "!decodeURIComponent(req.user)",
    "![].concat(req.user)",
    "!Object.keys({ u: req.user })[0]",
    "!String(req.user)[0]",
    "!Object.assign({ a: 1 }, req.user).a",
    "!String(req.user).trim()",
    "decodeURIComponent(req.user || '')",
    "String(lookup(req.user))",
    "!(req.headers.authorization || '')?.split(' ')",
    "(req.headers.authorization || '')?.length === undefined",
    "rows(req.user?.id)?.length === undefined",
    "!parseInt(rawVal, req.user)",
    "!someStr.trim(req.user || '')",
    "String('', req.user)",
    "!String(Object.keys({ u: req.user })[0], req.user)",
    "!'hello'.replace('x', req.user)",
    "![1, 2].join(req.user)",
    "!Array.isArray(rows(req.user?.id))",
    "!isNaN(req.user)",
]
REFUSED = [
    "!req.user",
    "req.user == null",
    "req.user === undefined",
    "!req.user?.id",
    "!lookup(req.user)",
    "lookup(req.user) === null",
    "!Boolean(req.user)",
    "!rows(req.user?.id).length",
    "!req.headers.authorization?.split(' ')[1]",
    "!(req.headers.authorization || '').split(' ')[1]",
    "(req.headers.authorization || '').split(' ').length !== 2",
    "!(req.headers.authorization || '').startsWith('Bearer ')",
]


def _status(cond):
    src = (
        f"export function g(req, res, next) {{ if ({cond}) {{ return res.status(401).end(); }}"
        " next(); }"
    )

    def names(n, f):
        if n == "g":
            return ResolvedTarget("function", file_path="a.ts", source=src, symbol="g")
        return None

    return resolve_guards([GuardRef("g", "a.ts")], names, EXPRESS_SEMANTICS).status


@pytest.mark.parametrize("cond", NOT_REFUSED)
def test_condition_false_for_anonymous_is_not_protected(cond):
    # ``optional`` when it certainly never refuses, ``not_determined`` when we cannot tell.
    assert _status(cond) in {"optional", "not_determined"}


@pytest.mark.parametrize("cond", REFUSED)
def test_condition_true_for_anonymous_stays_protected(cond):
    assert _status(cond) == "protected"


@pytest.mark.parametrize(
    "body",
    [
        (
            "const [k] = Object.keys({ u: req.user });"
            " if (!k) { return res.status(401).end(); } next();"
        ),
        "const s = String(req.user); if (!s.trim()) { return res.status(401).end(); } next();",
        (
            "const { a = undefined } = { a: req.headers.authorization ?? null };"
            " if (a === undefined) { return res.status(401).end(); } next();"
        ),
        (
            "const tok = lookup(req.user) ?? null;"
            " if (tok === null) { return res.status(401).end(); } next();"
        ),
        (
            "const [first, ...rest] = (req.headers.authorization || '').split(' ');"
            " if (!rest) { return res.status(401).end(); } next();"
        ),
        "const { ...rest } = req.user; if (!rest) { return res.status(401).end(); } next();",
    ],
)
def test_guard_body_false_for_anonymous_is_not_protected(body):
    src = f"export function g(req, res, next) {{ {body} }}"

    def names(n, f):
        if n != "g":
            return None
        return ResolvedTarget("function", file_path="a.ts", source=src, symbol="g")

    assert resolve_guards([GuardRef("g", "a.ts")], names, EXPRESS_SEMANTICS).status in {
        "optional",
        "not_determined",
    }


def test_refusal_line_is_the_return_line():
    src = (
        "export function requireAuth(req, res, next) {\n"
        "  if (!req.user) {\n"
        "    return res.status(401).json({ error: 'unauthorized' });\n"
        "  }\n"
        "  next();\n"
        "}\n"
    )
    res = resolve_guards(
        [GuardRef("requireAuth", "src/auth.ts")],
        _make_resolver({"src/auth.ts": src}),
        EXPRESS_SEMANTICS,
    )
    assert res.status == AUTH_STATUS_PROTECTED
    assert res.auth_symbols == ["requireAuth"]
    assert res.auth_evidence == ["src/auth.ts:3"]


def test_refusal_in_helper_file_uses_that_file():
    helper_src = (
        "export function deny(res) {\n  return res.status(401).json({ error: 'nope' });\n}\n"
    )
    guard_src = (
        "export function requireAuth(req, res, next) {\n"
        "  if (!req.user) {\n"
        "    return deny(res);\n"
        "  }\n"
        "  next();\n"
        "}\n"
    )
    res = resolve_guards(
        [GuardRef("requireAuth", "src/guard.ts")],
        _make_resolver({"src/guard.ts": guard_src, "src/helper.ts": helper_src}),
        EXPRESS_SEMANTICS,
    )
    assert res.status == AUTH_STATUS_PROTECTED
    assert res.auth_symbols == ["requireAuth"]
    assert res.auth_evidence == ["src/helper.ts:2"]


def test_second_route_with_same_guard_keeps_line():
    from arch_indexer.core.auth_resolver import HONO_SEMANTICS, HonoProject

    guard_src = (
        "export async function authMiddleware(c, next) {\n"
        "  if (!c.get('user')) {\n"
        "    return c.json({ error: 'unauthorized' }, 401);\n"
        "  }\n"
        "  await next();\n"
        "}\n"
    )
    calls = 0

    def names(n: str, f: str) -> ResolvedTarget | None:
        nonlocal calls
        if n == "authMiddleware":
            calls += 1
            return ResolvedTarget(
                "function", file_path="src/mw.ts", source=guard_src, symbol="authMiddleware"
            )
        return None

    hono = HonoProject()
    g = [GuardRef("authMiddleware", "src/routes.ts")]
    r1 = resolve_guards(g, names, HONO_SEMANTICS, route="/a", hono=hono)
    r2 = resolve_guards(g, names, HONO_SEMANTICS, route="/b", hono=hono)
    assert r1.status == AUTH_STATUS_PROTECTED
    assert r2.status == AUTH_STATUS_PROTECTED
    assert r1.auth_evidence == ["src/mw.ts:3"]
    assert r2.auth_evidence == ["src/mw.ts:3"]
    assert calls == 1


def test_public_route_has_no_line():
    src = "export function logReq(req, res, next) {\n  next();\n}\n"
    res = resolve_guards(
        [GuardRef("logReq", "src/log.ts")],
        _make_resolver({"src/log.ts": src}),
        EXPRESS_SEMANTICS,
    )
    assert res.status == AUTH_STATUS_PUBLIC
    assert res.auth_symbols == []
    assert res.auth_evidence == []


def test_library_guard_without_line_stores_empty_string():
    res = resolve_guards(
        [GuardRef("jwtGuard", "src/routes.ts")],
        _make_resolver(
            {},
            libraries={
                "jwtGuard": ResolvedTarget(
                    "library", library_name="express-jwt", file_path="", options={}
                )
            },
        ),
        EXPRESS_SEMANTICS,
    )
    assert res.status == AUTH_STATUS_PROTECTED
    assert res.auth_symbols == ["jwtGuard"]
    assert res.auth_evidence == [""]


def test_summarized_helper_preserves_refusal_line():
    from arch_indexer.core.auth_resolver import HONO_SEMANTICS, NEXT_ROUTE_SEMANTICS

    helper_throw = (
        "export function requireUser(req) {\n"
        "  if (!req.user) {\n"
        "    throw new UnauthorizedError();\n"
        "  }\n"
        "  return req.user;\n"
        "}\n"
    )
    route_assign = (
        "export function GET(req) {\n"
        "  const user = requireUser(req);\n"
        "  return Response.json(user);\n"
        "}\n"
    )
    res_assign = resolve_guards(
        [GuardRef("GET", "src/route.ts")],
        _make_resolver({"src/route.ts": route_assign, "src/helper.ts": helper_throw}),
        NEXT_ROUTE_SEMANTICS,
    )
    assert res_assign.status == AUTH_STATUS_PROTECTED
    assert res_assign.auth_evidence == ["src/helper.ts:3"]

    route_stmt = (
        "export function GET(req) {\n"
        "  requireUser(req);\n"
        "  return Response.json({ ok: true });\n"
        "}\n"
    )
    res_stmt = resolve_guards(
        [GuardRef("GET", "src/route.ts")],
        _make_resolver({"src/route.ts": route_stmt, "src/helper.ts": helper_throw}),
        NEXT_ROUTE_SEMANTICS,
    )
    assert res_stmt.status == AUTH_STATUS_PROTECTED
    assert res_stmt.auth_evidence == ["src/helper.ts:3"]

    helper_hono = "export function deny(c) {\n  return c.json({ error: 'nope' }, 401);\n}\n"
    mw_hono = (
        "export async function authMw(c, next) {\n"
        "  if (!c.get('user')) {\n"
        "    return deny(c);\n"
        "  }\n"
        "  await next();\n"
        "}\n"
    )
    res_hono = resolve_guards(
        [GuardRef("authMw", "src/mw.ts")],
        _make_resolver({"src/mw.ts": mw_hono, "src/helper.ts": helper_hono}),
        HONO_SEMANTICS,
    )
    assert res_hono.status == AUTH_STATUS_PROTECTED
    assert res_hono.auth_evidence == ["src/helper.ts:2"]


def test_finally_cleanup_does_not_overwrite_refusal_line():
    from arch_indexer.core.auth_resolver import NEXT_ROUTE_SEMANTICS

    src = (
        "export function GET(req) {\n"
        "  try {\n"
        "    if (!req.user) {\n"
        "      throw new UnauthorizedError();\n"
        "    }\n"
        "    return Response.json({ ok: true });\n"
        "  } finally {\n"
        "    console.log('done');\n"
        "  }\n"
        "}\n"
    )
    res = resolve_guards(
        [GuardRef("GET", "src/route.ts")],
        _make_resolver({"src/route.ts": src}),
        NEXT_ROUTE_SEMANTICS,
    )
    assert res.status == AUTH_STATUS_PROTECTED
    assert res.auth_evidence == ["src/route.ts:4"]


def test_non_refusal_helper_inside_refusal_does_not_overwrite_line():
    from arch_indexer.core.auth_resolver import NEXT_ROUTE_SEMANTICS

    format_src = (
        "export function formatError(req) {\n"
        "  return { error: 'unauthorized' };\n"
        "}\n"
        "export const formatArrow = (req) => ({ error: 'unauthorized' });\n"
    )

    next_route = (
        "export function GET(req) {\n"
        "  if (!req.user) {\n"
        "    return NextResponse.json(formatError(req), { status: 401 });\n"
        "  }\n"
        "  return Response.json({ ok: true });\n"
        "}\n"
    )
    res_next = resolve_guards(
        [GuardRef("GET", "src/route.ts")],
        _make_resolver({"src/route.ts": next_route, "src/format.ts": format_src}),
        NEXT_ROUTE_SEMANTICS,
    )
    assert res_next.status == AUTH_STATUS_PROTECTED
    assert res_next.auth_evidence == ["src/route.ts:3"]

    throw_route = (
        "export function GET(req) {\n"
        "  if (!req.user) {\n"
        "    throw new UnauthorizedError(formatArrow(req));\n"
        "  }\n"
        "  return Response.json({ ok: true });\n"
        "}\n"
    )
    res_throw = resolve_guards(
        [GuardRef("GET", "src/route.ts")],
        _make_resolver({"src/route.ts": throw_route, "src/format.ts": format_src}),
        NEXT_ROUTE_SEMANTICS,
    )
    assert res_throw.status == AUTH_STATUS_PROTECTED
    assert res_throw.auth_evidence == ["src/route.ts:3"]

    express_guard = (
        "export function guard(req, res, next) {\n"
        "  if (!req.user) {\n"
        "    res.status(401).json(formatError(req));\n"
        "    return;\n"
        "  }\n"
        "  next();\n"
        "}\n"
    )
    res_exp = resolve_guards(
        [GuardRef("guard", "src/auth.ts")],
        _make_resolver({"src/auth.ts": express_guard, "src/format.ts": format_src}),
        EXPRESS_SEMANTICS,
    )
    assert res_exp.status == AUTH_STATUS_PROTECTED
    assert res_exp.auth_evidence == ["src/auth.ts:3"]


def test_send_inside_declaration_or_condition_and_caught_throw_in_helper():
    from arch_indexer.core.auth_resolver import NEXT_ROUTE_SEMANTICS

    decl_guard = (
        "export function guard(req, res, next) {\n"
        "  if (!req.user) {\n"
        "    const r = res.status(401).json({ error: 'unauthorized' });\n"
        "    return r;\n"
        "  }\n"
        "  next();\n"
        "}\n"
    )
    res_decl = resolve_guards(
        [GuardRef("guard", "src/auth.ts")],
        _make_resolver({"src/auth.ts": decl_guard}),
        EXPRESS_SEMANTICS,
    )
    assert res_decl.status == AUTH_STATUS_PROTECTED
    assert res_decl.auth_evidence == ["src/auth.ts:3"]

    cond_guard = (
        "export function guard(req, res, next) {\n"
        "  if (!req.user) {\n"
        "    if (res.status(401).json({ error: 'unauthorized' })) { return; }\n"
        "  }\n"
        "  next();\n"
        "}\n"
    )
    res_cond = resolve_guards(
        [GuardRef("guard", "src/auth.ts")],
        _make_resolver({"src/auth.ts": cond_guard}),
        EXPRESS_SEMANTICS,
    )
    assert res_cond.status == AUTH_STATUS_PROTECTED
    assert res_cond.auth_evidence == ["src/auth.ts:3"]

    caught_helper = (
        "export function formatError(res) {\n"
        "  try {\n"
        "    throw new Error('x');\n"
        "  } catch (e) {\n"
        "    return { error: 'unauthorized' };\n"
        "  }\n"
        "}\n"
        "export function GET(req, res) {\n"
        "  if (!req.user) {\n"
        "    return NextResponse.json(formatError(res), { status: 401 });\n"
        "  }\n"
        "  return Response.json({ ok: true });\n"
        "}\n"
    )
    res_caught = resolve_guards(
        [GuardRef("GET", "src/route.ts")],
        _make_resolver({"src/route.ts": caught_helper}),
        NEXT_ROUTE_SEMANTICS,
    )
    assert res_caught.status == AUTH_STATUS_PROTECTED
    assert res_caught.auth_evidence == ["src/route.ts:10"]


def test_next_exits_abort_rejected_promise_and_catch_swallow_lines():
    from arch_indexer.core.auth_resolver import NEXT_ROUTE_SEMANTICS

    libs = {
        "redirect": ResolvedTarget(
            "library", library_name="next/navigation", symbol="next/navigation.redirect"
        ),
        "permanentRedirect": ResolvedTarget(
            "library", library_name="next/navigation", symbol="next/navigation.permanentRedirect"
        ),
        "unauthorized": ResolvedTarget(
            "library", library_name="next/navigation", symbol="next/navigation.unauthorized"
        ),
        "forbidden": ResolvedTarget(
            "library", library_name="next/navigation", symbol="next/navigation.forbidden"
        ),
    }

    for call_expr in (
        "redirect('/login')",
        "permanentRedirect('/login')",
        "unauthorized()",
        "forbidden()",
        "req.abort(401)",
        "req.abort(403)",
    ):
        src = (
            "export function GET(req) {\n"
            "  if (!req.user) {\n"
            f"    {call_expr};\n"
            "  }\n"
            "  return Response.json({ ok: true });\n"
            "}\n"
        )
        res = resolve_guards(
            [GuardRef("GET", "src/route.ts")],
            _make_resolver({"src/route.ts": src}, libraries=libs),
            NEXT_ROUTE_SEMANTICS,
        )
        assert res.status == AUTH_STATUS_PROTECTED
        assert res.auth_evidence == ["src/route.ts:3"]

    promise_reject_src = (
        "export async function GET(req) {\n"
        "  if (!req.user) {\n"
        "    await new Promise((_, reject) => {\n"
        "      reject(new UnauthorizedError());\n"
        "    });\n"
        "  }\n"
        "  return Response.json({ ok: true });\n"
        "}\n"
    )
    res_rej = resolve_guards(
        [GuardRef("GET", "src/route.ts")],
        _make_resolver({"src/route.ts": promise_reject_src}),
        NEXT_ROUTE_SEMANTICS,
    )
    assert res_rej.status == AUTH_STATUS_PROTECTED
    assert res_rej.auth_evidence == ["src/route.ts:4"]

    for swallow_expr in ("check(req).catch(() => null)", "check(req).then((u) => u, () => null)"):
        swallow_src = (
            "export async function check(req) {\n"
            "  if (!req.user) throw new UnauthorizedError();\n"
            "  return req.user;\n"
            "}\n"
            "export async function GET(req) {\n"
            f"  const user = await {swallow_expr};\n"
            "  if (!user) {\n"
            "    return NextResponse.json({ error: 'unauthorized' }, { status: 401 });\n"
            "  }\n"
            "  return Response.json({ ok: true });\n"
            "}\n"
        )
        res_swallow = resolve_guards(
            [GuardRef("GET", "src/route.ts")],
            _make_resolver({"src/route.ts": swallow_src}),
            NEXT_ROUTE_SEMANTICS,
        )
        assert res_swallow.status == AUTH_STATUS_PROTECTED
        assert res_swallow.auth_evidence == ["src/route.ts:8"]


def test_refusal_line_travels_with_value():
    from arch_indexer.core.auth_resolver import NEXT_ROUTE_SEMANTICS

    deferred_check_src = (
        "export async function check(req) {\n"
        "  if (!req.user) throw new UnauthorizedError();\n"
        "  return req.user;\n"
        "}\n"
        "export async function GET(req) {\n"
        "  const p = check(req);\n"
        "  try { await p; } catch {\n"
        "    return NextResponse.json({ error: 'no' }, { status: 401 });\n"
        "  }\n"
        "  return Response.json({ ok: true });\n"
        "}\n"
    )
    res_deferred = resolve_guards(
        [GuardRef("GET", "src/route.ts")],
        _make_resolver({"src/route.ts": deferred_check_src}),
        NEXT_ROUTE_SEMANTICS,
    )
    assert res_deferred.status == AUTH_STATUS_PROTECTED
    assert res_deferred.auth_evidence == ["src/route.ts:8"]

    deferred_promise_src = (
        "export async function GET(req) {\n"
        "  if (!req.user) {\n"
        "    const p = new Promise((_, r) => { r(new UnauthorizedError()); });\n"
        "    try { await p; } catch {\n"
        "      return NextResponse.json({ error: 'no' }, { status: 401 });\n"
        "    }\n"
        "  }\n"
        "  return Response.json({ ok: true });\n"
        "}\n"
    )
    res_promise = resolve_guards(
        [GuardRef("GET", "src/route.ts")],
        _make_resolver({"src/route.ts": deferred_promise_src}),
        NEXT_ROUTE_SEMANTICS,
    )
    assert res_promise.status == AUTH_STATUS_PROTECTED
    assert res_promise.auth_evidence == ["src/route.ts:5"]

    unreturned_resp_src = (
        "export function makeUnauth() {\n"
        "  return NextResponse.json({ error: 'no' }, { status: 401 });\n"
        "}\n"
        "export function GET(req) {\n"
        "  const unused = makeUnauth();\n"
        "  if (!req.user) {\n"
        "    return NextResponse.json({ error: 'no' }, { status: 401 });\n"
        "  }\n"
        "  return Response.json({ ok: true });\n"
        "}\n"
    )
    res_unreturned = resolve_guards(
        [GuardRef("GET", "src/route.ts")],
        _make_resolver({"src/route.ts": unreturned_resp_src}),
        NEXT_ROUTE_SEMANTICS,
    )
    assert res_unreturned.status == AUTH_STATUS_PROTECTED
    assert res_unreturned.auth_evidence == ["src/route.ts:7"]
