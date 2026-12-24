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
