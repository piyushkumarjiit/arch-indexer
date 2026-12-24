"""Tests for shared login guard resolver (PR 5a)."""

from __future__ import annotations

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


def test_express_jwt_class_a_with_and_without_credentials_required_false():
    """express-jwt with and without credentialsRequired: false."""
    libs = {
        "jwtRequired": ResolvedTarget(
            kind="library",
            library_name="express-jwt",
            symbol="express-jwt",
        ),
        "jwtOptional": ResolvedTarget(
            kind="library",
            library_name="express-jwt",
            symbol="express-jwt",
            options={"credentialsRequired": False},
        ),
    }
    res_req = resolve_guards(
        [GuardRef(name="jwtRequired", file_path="routes.ts")],
        resolve_name=_make_resolver({}, libraries=libs),
        framework=EXPRESS_SEMANTICS,
    )
    assert res_req.status == AUTH_STATUS_PROTECTED
    assert res_req.auth_symbols == ["jwtRequired"]

    res_opt = resolve_guards(
        [GuardRef(name="jwtOptional", file_path="routes.ts")],
        resolve_name=_make_resolver({}, libraries=libs),
        framework=EXPRESS_SEMANTICS,
    )
    assert res_opt.status == AUTH_STATUS_OPTIONAL
    assert res_opt.auth_symbols == []

    # Also test inline call text with credentialsRequired: false
    res_inline = resolve_guards(
        [
            GuardRef(
                name="expressjwt",
                file_path="routes.ts",
                call_text="expressjwt({ secret: 's', credentialsRequired: false })",
            )
        ],
        resolve_name=_make_resolver(
            {},
            libraries={
                "expressjwt": ResolvedTarget(kind="library", library_name="express-jwt"),
            },
        ),
        framework=EXPRESS_SEMANTICS,
    )
    assert res_inline.status == AUTH_STATUS_OPTIONAL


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
    res_jwt = resolve_guards(
        [
            GuardRef(
                name="expressjwt",
                file_path="routes.ts",
                call_text="expressjwt({ secret, optional })",
            )
        ],
        resolve_name=_make_resolver(
            {},
            libraries={"expressjwt": ResolvedTarget(kind="library", library_name="express-jwt")},
        ),
        framework=EXPRESS_SEMANTICS,
    )
    assert res_jwt.status == AUTH_STATUS_PROTECTED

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
        == AUTH_STATUS_PROTECTED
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
