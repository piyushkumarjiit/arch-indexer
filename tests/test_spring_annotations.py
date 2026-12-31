"""Tests for Spring Security method-level annotation soundness, status, and evidence."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from arch_indexer.core.auth_status import (
    AUTH_REASON_FRAMEWORK_NOT_READ,
    AUTH_REASON_UNRESOLVED_GUARD,
    AUTH_STATUS_NOT_DETERMINED,
    AUTH_STATUS_PROTECTED,
)
from arch_indexer.indexer import run_index
from arch_indexer.plugins.base import IndexUnit
from arch_indexer.plugins.java_plugin import JavaPlugin


def _index_java_files(tmp_path: Path, files: dict[str, str]) -> dict[tuple[str, str], dict]:
    paths: list[Path] = []
    for rel, content in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
        paths.append(p)
    plugin = JavaPlugin()
    unit = IndexUnit(
        unit_id="java-test",
        name="java-test",
        language="java",
        root_dir=tmp_path,
        files=paths,
    )
    res = plugin.index_unit_tier2(unit)
    return {
        (ep["method"], ep["route_or_trigger"]): ep for ep in res.entrypoints if ep["kind"] == "http"
    }


def test_preauthorize_expressions_both_ways(tmp_path: Path) -> None:
    """Only closed-list @PreAuthorize expressions are protected; all others are not_determined."""
    by_route = _index_java_files(
        tmp_path,
        {
            "src/main/java/app/SecurityConfig.java": """
package app;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;

@EnableMethodSecurity
public class SecurityConfig {}
""",
            "src/main/java/app/DemoController.java": """
package app;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class DemoController {
    @PreAuthorize("isAuthenticated()")
    @GetMapping("/ok/is-auth")
    public void okIsAuth() {}

    @PreAuthorize("isFullyAuthenticated()")
    @GetMapping("/ok/is-full")
    public void okIsFull() {}

    @PreAuthorize("denyAll()")
    @GetMapping("/ok/deny-all")
    public void okDenyAll() {}

    @PreAuthorize("hasRole('USER')")
    @GetMapping("/ok/has-role")
    public void okHasRole() {}

    @PreAuthorize("hasAuthority('SCOPE_read')")
    @GetMapping("/ok/has-auth")
    public void okHasAuth() {}

    @PreAuthorize("hasAnyRole('ADMIN', 'USER')")
    @GetMapping("/ok/has-any-role")
    public void okHasAnyRole() {}

    @PreAuthorize("hasAnyAuthority('A', 'B')")
    @GetMapping("/ok/has-any-auth")
    public void okHasAnyAuth() {}

    @PreAuthorize("hasRole('USER') and @authz.check(#id)")
    @GetMapping("/ok/and-either")
    public void okAndEither() {}

    @PreAuthorize("@authz.check(#id) && isAuthenticated()")
    @GetMapping("/ok/and-right")
    public void okAndRight() {}

    @PreAuthorize("hasRole('ADMIN') or hasRole('USER')")
    @GetMapping("/ok/or-both")
    public void okOrBoth() {}

    @PreAuthorize("permitAll()")
    @GetMapping("/bad/permit-all")
    public void badPermitAll() {}

    @PreAuthorize("isAnonymous()")
    @GetMapping("/bad/is-anon")
    public void badIsAnon() {}

    @PreAuthorize("true")
    @GetMapping("/bad/true")
    public void badTrue() {}

    @PreAuthorize("hasRole('ANONYMOUS')")
    @GetMapping("/bad/role-anon")
    public void badRoleAnon() {}

    @PreAuthorize("hasAuthority('ROLE_ANONYMOUS')")
    @GetMapping("/bad/auth-anon")
    public void badAuthAnon() {}

    @PreAuthorize("hasAnyRole('USER', 'ANONYMOUS')")
    @GetMapping("/bad/any-role-anon")
    public void badAnyRoleAnon() {}

    @PreAuthorize("hasRole('USER') or isAnonymous()")
    @GetMapping("/bad/or-mixed")
    public void badOrMixed() {}

    @PreAuthorize("!isAnonymous()")
    @GetMapping("/bad/negated")
    public void badNegated() {}

    @PreAuthorize("@customBean.allow(#id)")
    @GetMapping("/bad/custom")
    public void badCustom() {}

    @PreAuthorize(Roles.USER_EXPR)
    @GetMapping("/bad/non-literal")
    public void badNonLiteral() {}

    @GetMapping("/open/unguarded")
    public void openUnguarded() {}
}
""",
        },
    )

    for path in (
        "/ok/is-auth",
        "/ok/is-full",
        "/ok/deny-all",
        "/ok/has-role",
        "/ok/has-auth",
        "/ok/has-any-role",
        "/ok/has-any-auth",
        "/ok/and-either",
        "/ok/and-right",
        "/ok/or-both",
    ):
        ep = by_route[("GET", path)]
        assert ep["auth_status"] == AUTH_STATUS_PROTECTED, path
        assert ep["auth_status_reason"] is None, path
        ev = json.loads(ep["auth_evidence"])
        assert len(ev) == 1 and ev[0].startswith("src/main/java/app/DemoController.java:")

    for path in (
        "/bad/permit-all",
        "/bad/is-anon",
        "/bad/true",
        "/bad/role-anon",
        "/bad/auth-anon",
        "/bad/any-role-anon",
        "/bad/or-mixed",
        "/bad/negated",
        "/bad/custom",
        "/bad/non-literal",
    ):
        ep = by_route[("GET", path)]
        assert ep["auth_status"] == AUTH_STATUS_NOT_DETERMINED, path
        assert ep["auth_status_reason"] == AUTH_REASON_UNRESOLVED_GUARD, path
        assert ep["auth_evidence"] is None, path

    unguarded = by_route[("GET", "/open/unguarded")]
    assert unguarded["auth_status"] == AUTH_STATUS_NOT_DETERMINED
    assert unguarded["auth_status_reason"] == AUTH_REASON_FRAMEWORK_NOT_READ
    assert unguarded["auth_evidence"] is None


def test_secured_and_roles_allowed_and_deny_all(tmp_path: Path) -> None:
    """@Secured, @RolesAllowed, and @DenyAll require literal non-anonymous names and flags."""
    by_route = _index_java_files(
        tmp_path,
        {
            "src/main/java/app/SecurityConfig.java": """
package app;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;

@EnableMethodSecurity(securedEnabled = true, jsr250Enabled = true)
public class SecurityConfig {}
""",
            "src/main/java/app/RoleController.java": """
package app;
import jakarta.annotation.security.DenyAll;
import jakarta.annotation.security.PermitAll;
import jakarta.annotation.security.RolesAllowed;
import org.springframework.security.access.annotation.Secured;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class RoleController {
    @Secured("ROLE_ADMIN")
    @GetMapping("/sec/ok")
    public void secOk() {}

    @Secured({"ROLE_USER", "ROLE_EDITOR"})
    @GetMapping("/sec/ok-multi")
    public void secOkMulti() {}

    @Secured("IS_AUTHENTICATED_ANONYMOUSLY")
    @GetMapping("/sec/bad-anon")
    public void secBadAnon() {}

    @Secured({"ROLE_USER", "ROLE_ANONYMOUS"})
    @GetMapping("/sec/bad-mixed")
    public void secBadMixed() {}

    @Secured(Roles.ADMIN)
    @GetMapping("/sec/bad-nonlit")
    public void secBadNonLit() {}

    @RolesAllowed("ANONYMOUS")
    @GetMapping("/jsr/bad-anon")
    public void jsrBadAnon() {}

    @DenyAll
    @GetMapping("/jsr/deny")
    public void jsrDeny() {}
}

@RolesAllowed("ADMIN")
@RestController
class InheritedRoleController {
    @GetMapping("/jsr/inherited")
    public void jsrInherited() {}

    @PermitAll
    @GetMapping("/jsr/permit")
    public void jsrPermit() {}
}
""",
        },
    )

    assert by_route[("GET", "/sec/ok")]["auth_status"] == AUTH_STATUS_PROTECTED
    assert by_route[("GET", "/sec/ok-multi")]["auth_status"] == AUTH_STATUS_PROTECTED
    assert by_route[("GET", "/jsr/deny")]["auth_status"] == AUTH_STATUS_PROTECTED

    inherited = by_route[("GET", "/jsr/inherited")]
    assert inherited["auth_status"] == AUTH_STATUS_PROTECTED
    assert json.loads(inherited["auth_evidence"]) == ["src/main/java/app/RoleController.java:41"]

    permit = by_route[("GET", "/jsr/permit")]
    assert permit["auth_status"] == AUTH_STATUS_NOT_DETERMINED
    assert permit["auth_status_reason"] == AUTH_REASON_FRAMEWORK_NOT_READ

    for path in ("/sec/bad-anon", "/sec/bad-mixed", "/sec/bad-nonlit", "/jsr/bad-anon"):
        ep = by_route[("GET", path)]
        assert ep["auth_status"] == AUTH_STATUS_NOT_DETERMINED, path
        assert ep["auth_status_reason"] == AUTH_REASON_UNRESOLVED_GUARD, path


def test_method_security_absent_and_wrong_flag(tmp_path: Path) -> None:
    """Annotations without matching method-security enablement stay not_determined."""
    controller = """
package app;
import jakarta.annotation.security.DenyAll;
import jakarta.annotation.security.RolesAllowed;
import org.springframework.security.access.annotation.Secured;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class FlagController {
    @PreAuthorize("isAuthenticated()")
    @GetMapping("/pre")
    public void pre() {}

    @Secured("ROLE_ADMIN")
    @GetMapping("/sec")
    public void sec() {}

    @RolesAllowed("ADMIN")
    @GetMapping("/jsr")
    public void jsr() {}

    @DenyAll
    @GetMapping("/deny")
    public void deny() {}
}
"""
    # 1. Method security absent
    absent = _index_java_files(
        tmp_path / "absent",
        {"src/main/java/app/FlagController.java": controller},
    )
    for path in ("/pre", "/sec", "/jsr", "/deny"):
        assert absent[("GET", path)]["auth_status"] == AUTH_STATUS_NOT_DETERMINED
        assert absent[("GET", path)]["auth_status_reason"] == AUTH_REASON_UNRESOLVED_GUARD

    # 2. @EnableGlobalMethodSecurity with no args enables nothing
    empty_global = _index_java_files(
        tmp_path / "empty_global",
        {
            "src/main/java/app/Cfg.java": (
                "package app;\n"
                "import org.springframework.security.config.annotation.method.configuration"
                ".EnableGlobalMethodSecurity;\n"
                "@EnableGlobalMethodSecurity\npublic class Cfg {}\n"
            ),
            "src/main/java/app/FlagController.java": controller,
        },
    )
    for path in ("/pre", "/sec", "/jsr", "/deny"):
        assert empty_global[("GET", path)]["auth_status"] == AUTH_STATUS_NOT_DETERMINED

    # 3. @EnableMethodSecurity(prePostEnabled = false, securedEnabled = flag)
    wrong_flag = _index_java_files(
        tmp_path / "wrong_flag",
        {
            "src/main/java/app/Cfg.java": (
                "package app;\n"
                "import org.springframework.security.config.annotation.method.configuration"
                ".EnableMethodSecurity;\n"
                "@EnableMethodSecurity(prePostEnabled = false, securedEnabled = flag)\n"
                "public class Cfg {}\n"
            ),
            "src/main/java/app/FlagController.java": controller,
        },
    )
    for path in ("/pre", "/sec", "/jsr", "/deny"):
        assert wrong_flag[("GET", path)]["auth_status"] == AUTH_STATUS_NOT_DETERMINED

    # 4. @EnableGlobalMethodSecurity(securedEnabled = true) enables only @Secured
    secured_only = _index_java_files(
        tmp_path / "secured_only",
        {
            "src/main/java/app/Cfg.java": (
                "package app;\n"
                "import org.springframework.security.config.annotation.method.configuration"
                ".EnableGlobalMethodSecurity;\n"
                "@EnableGlobalMethodSecurity(securedEnabled = true)\npublic class Cfg {}\n"
            ),
            "src/main/java/app/FlagController.java": controller,
        },
    )
    assert secured_only[("GET", "/sec")]["auth_status"] == AUTH_STATUS_PROTECTED
    for path in ("/pre", "/jsr", "/deny"):
        assert secured_only[("GET", path)]["auth_status"] == AUTH_STATUS_NOT_DETERMINED


def test_anonymous_call_in_unit_blocks_role_checks_only(tmp_path: Path) -> None:
    """Any anonymous( call in the unit makes role checks not_determined, not isAuthenticated."""
    by_route = _index_java_files(
        tmp_path,
        {
            "src/main/java/app/SecurityConfig.java": """
package app;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;

@EnableMethodSecurity(securedEnabled = true, jsr250Enabled = true)
public class SecurityConfig {
    void configure(HttpSecurity http) throws Exception {
        http.anonymous(a -> a.authorities("ROLE_USER"));
    }
}
""",
            "src/main/java/app/Ctrl.java": """
package app;
import jakarta.annotation.security.DenyAll;
import jakarta.annotation.security.RolesAllowed;
import org.springframework.security.access.annotation.Secured;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class Ctrl {
    @PreAuthorize("hasRole('USER')")
    @GetMapping("/role")
    public void role() {}

    @Secured("ROLE_USER")
    @GetMapping("/sec")
    public void sec() {}

    @RolesAllowed("USER")
    @GetMapping("/jsr")
    public void jsr() {}

    @PreAuthorize("isAuthenticated()")
    @GetMapping("/auth")
    public void auth() {}

    @PreAuthorize("isAuthenticated() and hasRole('USER')")
    @GetMapping("/and")
    public void andExpr() {}

    @PreAuthorize("isAuthenticated() or hasRole('USER')")
    @GetMapping("/or")
    public void orExpr() {}

    @DenyAll
    @GetMapping("/deny")
    public void deny() {}
}
""",
        },
    )

    for path in ("/role", "/sec", "/jsr", "/or"):
        assert by_route[("GET", path)]["auth_status"] == AUTH_STATUS_NOT_DETERMINED, path
        assert by_route[("GET", path)]["auth_status_reason"] == AUTH_REASON_UNRESOLVED_GUARD, path

    for path in ("/auth", "/and", "/deny"):
        assert by_route[("GET", path)]["auth_status"] == AUTH_STATUS_PROTECTED, path


def test_incremental_edit_security_config_reindexes_controllers(tmp_path: Path) -> None:
    """Editing @EnableMethodSecurity in SecurityConfig updates controller routes incrementally."""
    repo = tmp_path / "repo"
    repo.mkdir(parents=True, exist_ok=True)
    (repo / "pom.xml").write_text("<project/>", encoding="utf-8")
    cfg = repo / "src/main/java/app/SecurityConfig.java"
    ctrl = repo / "src/main/java/app/Ctrl.java"
    cfg.parent.mkdir(parents=True, exist_ok=True)
    cfg.write_text(
        "package app;\n"
        "import org.springframework.security.config.annotation.method.configuration"
        ".EnableMethodSecurity;\n"
        "@EnableMethodSecurity\n"
        "public class SecurityConfig {}\n",
        encoding="utf-8",
    )
    ctrl.write_text(
        "package app;\n"
        "import org.springframework.security.access.prepost.PreAuthorize;\n"
        "import org.springframework.web.bind.annotation.GetMapping;\n"
        "import org.springframework.web.bind.annotation.RestController;\n"
        "@RestController\n"
        "public class Ctrl {\n"
        '    @PreAuthorize("isAuthenticated()")\n'
        '    @GetMapping("/secret")\n'
        "    public void secret() {}\n"
        "}\n",
        encoding="utf-8",
    )

    cache = tmp_path / "cache"
    docs = tmp_path / "docs"
    run_index(repo, cache_dir=cache, docs_dir=str(docs), offline=True, tier2_only=True)

    db_path = next(cache.glob("repos/*/index.db"))
    with sqlite3.connect(db_path) as conn:
        row = conn.execute(
            "SELECT auth_status, auth_status_reason FROM entrypoints "
            "WHERE route_or_trigger = '/secret'"
        ).fetchone()
        assert row == (AUTH_STATUS_PROTECTED, None)

    cfg.write_text("package app;\npublic class SecurityConfig {}\n", encoding="utf-8")
    run_index(repo, cache_dir=cache, docs_dir=str(docs), offline=True, tier2_only=True)

    with sqlite3.connect(db_path) as conn:
        row = conn.execute(
            "SELECT auth_status, auth_status_reason FROM entrypoints "
            "WHERE route_or_trigger = '/secret'"
        ).fetchone()
        assert row == (AUTH_STATUS_NOT_DETERMINED, AUTH_REASON_UNRESOLVED_GUARD)


def test_concat_strings_and_spel_ternary_are_not_proven(tmp_path: Path) -> None:
    """String concatenation and SpEL ternary/Elvis expressions must not be marked protected."""
    by_route = _index_java_files(
        tmp_path,
        {
            "src/main/java/app/SecurityConfig.java": """
package app;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;

@EnableMethodSecurity(securedEnabled = true, jsr250Enabled = true)
public class SecurityConfig {}
""",
            "src/main/java/app/EdgeController.java": """
package app;
import jakarta.annotation.security.RolesAllowed;
import org.springframework.security.access.annotation.Secured;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class EdgeController {
    @Secured("ROLE_" + "ANONYMOUS")
    @GetMapping("/bad/secured-concat")
    public void securedConcat() {}

    @RolesAllowed("ROLE_" + "ANONYMOUS")
    @GetMapping("/bad/roles-concat")
    public void rolesConcat() {}

    @PreAuthorize("hasRole('" + "ANONYMOUS" + "')")
    @GetMapping("/bad/pre-concat-role")
    public void preConcatRole() {}

    @PreAuthorize("isAuthenticated() && " + MY_EXPR + "")
    @GetMapping("/bad/pre-concat-and")
    public void preConcatAnd() {}

    @PreAuthorize("isAuthenticated() and #flag ? hasRole('ADMIN') : permitAll()")
    @GetMapping("/bad/ternary")
    public void ternary() {}

    @PreAuthorize("(isAuthenticated()) and #flag ? hasRole('ADMIN') : permitAll()")
    @GetMapping("/bad/paren-ternary")
    public void parenTernary() {}

    @PreAuthorize("isAuthenticated() ?: permitAll()")
    @GetMapping("/bad/elvis")
    public void elvis() {}

    @PreAuthorize("hasRole('USER?ADMIN')")
    @GetMapping("/ok/question-in-literal")
    public void questionInLiteral() {}
}
""",
        },
    )

    for path in (
        "/bad/secured-concat",
        "/bad/roles-concat",
        "/bad/pre-concat-role",
        "/bad/pre-concat-and",
        "/bad/ternary",
        "/bad/paren-ternary",
        "/bad/elvis",
    ):
        ep = by_route[("GET", path)]
        assert ep["auth_status"] == AUTH_STATUS_NOT_DETERMINED, path
        assert ep["auth_status_reason"] == AUTH_REASON_UNRESOLVED_GUARD, path

    ok_ep = by_route[("GET", "/ok/question-in-literal")]
    assert ok_ep["auth_status"] == AUTH_STATUS_PROTECTED


def test_incremental_edit_bootstrap_class_reindexes_controllers(tmp_path: Path) -> None:
    """Removing @EnableMethodSecurity from @SpringBootApplication/@Configuration widens reindex."""
    repo = tmp_path / "repo"
    repo.mkdir(parents=True, exist_ok=True)
    (repo / "pom.xml").write_text("<project/>", encoding="utf-8")
    app = repo / "src/main/java/app/Bootstrap.java"
    ctrl = repo / "src/main/java/app/Ctrl.java"
    app.parent.mkdir(parents=True, exist_ok=True)
    app.write_text(
        "package app;\n"
        "import org.springframework.boot.autoconfigure.SpringBootApplication;\n"
        "import org.springframework.security.config.annotation.method.configuration"
        ".EnableMethodSecurity;\n"
        "@SpringBootApplication\n"
        "@EnableMethodSecurity\n"
        "public class Bootstrap {}\n",
        encoding="utf-8",
    )
    ctrl.write_text(
        "package app;\n"
        "import org.springframework.security.access.prepost.PreAuthorize;\n"
        "import org.springframework.web.bind.annotation.GetMapping;\n"
        "import org.springframework.web.bind.annotation.RestController;\n"
        "@RestController\n"
        "public class Ctrl {\n"
        '    @PreAuthorize("isAuthenticated()")\n'
        '    @GetMapping("/secret")\n'
        "    public void secret() {}\n"
        "}\n",
        encoding="utf-8",
    )

    cache = tmp_path / "cache"
    docs = tmp_path / "docs"
    run_index(repo, cache_dir=cache, docs_dir=str(docs), offline=True, tier2_only=True)

    db_path = next(cache.glob("repos/*/index.db"))
    with sqlite3.connect(db_path) as conn:
        row = conn.execute(
            "SELECT auth_status, auth_status_reason FROM entrypoints "
            "WHERE route_or_trigger = '/secret'"
        ).fetchone()
        assert row == (AUTH_STATUS_PROTECTED, None)

    app.write_text(
        "package app;\n"
        "import org.springframework.boot.autoconfigure.SpringBootApplication;\n"
        "@SpringBootApplication\n"
        "public class Bootstrap {}\n",
        encoding="utf-8",
    )
    run_index(repo, cache_dir=cache, docs_dir=str(docs), offline=True, tier2_only=True)

    with sqlite3.connect(db_path) as conn:
        row = conn.execute(
            "SELECT auth_status, auth_status_reason FROM entrypoints "
            "WHERE route_or_trigger = '/secret'"
        ).fetchone()
        assert row == (AUTH_STATUS_NOT_DETERMINED, AUTH_REASON_UNRESOLVED_GUARD)
