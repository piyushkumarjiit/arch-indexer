"""Tests for Spring Security SecurityFilterChain and WebSecurityCustomizer login-guard reader."""
# ruff: noqa: E501

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from arch_indexer.indexer import run_index


def _write_files(root: Path, files: dict[str, str]) -> None:
    for rel, content in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")


def _index_and_fetch(
    root: Path, *, force_full: bool = True
) -> dict[tuple[str, str], tuple[str, str | None, str | None]]:
    cache = root / ".arch-cache"
    docs = root / ".arch-docs"
    res = run_index(
        root,
        cache_dir=cache,
        docs_dir=str(docs),
        force_full=force_full,
        offline=True,
        tier2_only=True,
    )
    assert res in (0, 2)
    db_path = next(cache.glob("repos/*/index.db"))
    db = sqlite3.connect(db_path)
    try:
        rows = db.execute(
            "SELECT method, route_or_trigger, auth_status, auth_status_reason, auth_evidence "
            "FROM entrypoints WHERE kind = 'http'"
        ).fetchall()
    finally:
        db.close()
    return {(str(m), str(p)): (st, rsn, ev) for m, p, st, rsn, ev in rows}


def _pom_boot(version: str) -> str:
    return (
        "<project><parent><groupId>org.springframework.boot</groupId>"
        "<artifactId>spring-boot-starter-parent</artifactId>"
        f"<version>{version}</version></parent></project>\n"
    )


def test_single_chain_permit_all_and_any_request_authenticated(tmp_path: Path) -> None:
    """1. Single chain with permitAll() before anyRequest().authenticated() + file:line evidence."""
    _write_files(
        tmp_path,
        {
            "pom.xml": _pom_boot("3.3.5"),
            "src/main/java/app/SecurityConfig.java": """
                package app;
                import org.springframework.context.annotation.Bean;
                import org.springframework.context.annotation.Configuration;
                import org.springframework.security.config.annotation.web.builders.HttpSecurity;
                import org.springframework.security.web.SecurityFilterChain;

                @Configuration
                public class SecurityConfig {
                    @Bean
                    SecurityFilterChain chain(HttpSecurity http) throws Exception {
                        return http.authorizeHttpRequests(auth -> auth
                            .requestMatchers("/public/**").permitAll()
                            .anyRequest().authenticated()
                        ).build();
                    }
                }
            """,
            "src/main/java/app/DemoController.java": """
                package app;
                import org.springframework.web.bind.annotation.*;

                @RestController
                public class DemoController {
                    @GetMapping("/public/ping") public String ping() { return "ok"; }
                    @GetMapping("/private/data") public String data() { return "secret"; }
                }
            """,
        },
    )
    got = _index_and_fetch(tmp_path)
    assert got[("GET", "/public/ping")] == ("public", None, None)
    st, rsn, ev = got[("GET", "/private/data")]
    assert st == "protected"
    assert rsn is None
    assert ev is not None
    locs = json.loads(ev)
    assert len(locs) == 1 and locs[0].startswith("src/main/java/app/SecurityConfig.java:")


def test_multi_chain_order_scoped_and_fallback(tmp_path: Path) -> None:
    """2. Multi-chain @Order(1) scoped antMatcher + @Order(2) fallback with roles & AntPathRequestMatcher."""
    _write_files(
        tmp_path,
        {
            "pom.xml": _pom_boot("3.3.5"),
            "src/main/java/app/SecurityConfig.java": """
                package app;
                import org.springframework.context.annotation.Bean;
                import org.springframework.context.annotation.Configuration;
                import org.springframework.core.annotation.Order;
                import org.springframework.security.config.annotation.web.builders.HttpSecurity;
                import org.springframework.security.web.SecurityFilterChain;
                import org.springframework.security.web.util.matcher.AntPathRequestMatcher;

                @Configuration
                public class SecurityConfig {
                    @Bean @Order(1)
                    SecurityFilterChain adminChain(HttpSecurity http) throws Exception {
                        return http.antMatcher("/admin/**")
                            .authorizeHttpRequests(auth -> auth
                                .requestMatchers(new AntPathRequestMatcher("/admin/login")).permitAll()
                                .requestMatchers(new AntPathRequestMatcher("/admin/**")).hasRole("ADMIN")
                            ).build();
                    }

                    @Bean @Order(2)
                    SecurityFilterChain userChain(HttpSecurity http) throws Exception {
                        return http.authorizeHttpRequests(auth -> auth
                            .requestMatchers("/login").permitAll()
                            .anyRequest().hasRole("USER")
                        ).build();
                    }
                }
            """,
            "src/main/java/app/Ctrl.java": """
                package app;
                import org.springframework.web.bind.annotation.*;
                @RestController
                public class Ctrl {
                    @GetMapping("/admin/login") public void al() {}
                    @GetMapping("/admin/users") public void au() {}
                    @GetMapping("/login") public void ul() {}
                    @GetMapping("/orders") public void ord() {}
                }
            """,
        },
    )
    got = _index_and_fetch(tmp_path)
    assert got[("GET", "/admin/login")][0] == "public"
    assert got[("GET", "/admin/users")][0] == "protected"
    assert got[("GET", "/login")][0] == "public"
    assert got[("GET", "/orders")][0] == "protected"


def test_dynamic_matcher_before_any_request_stays_not_determined(tmp_path: Path) -> None:
    """3. Dynamic requestMatchers(urls).permitAll() before anyRequest().authenticated() -> not_determined."""
    _write_files(
        tmp_path,
        {
            "pom.xml": _pom_boot("3.3.5"),
            "src/main/java/app/SecurityConfig.java": """
                package app;
                import org.springframework.context.annotation.*;
                import org.springframework.security.config.annotation.web.builders.HttpSecurity;
                import org.springframework.security.web.SecurityFilterChain;

                @Configuration
                public class SecurityConfig {
                    @Bean
                    SecurityFilterChain chain(HttpSecurity http, IgnoreCfg cfg) throws Exception {
                        String[] urls = cfg.getUrls();
                        return http.authorizeHttpRequests(auth -> auth
                            .requestMatchers(urls).permitAll()
                            .anyRequest().authenticated()
                        ).build();
                    }
                }
            """,
            "src/main/java/app/Ctrl.java": """
                package app;
                import org.springframework.web.bind.annotation.*;
                @RestController
                public class Ctrl {
                    @GetMapping("/items") public void items() {}
                }
            """,
        },
    )
    got = _index_and_fetch(tmp_path)
    assert got[("GET", "/items")][0] == "not_determined"


def test_web_security_customizer_ignoring_overrides_chain(tmp_path: Path) -> None:
    """4. WebSecurityCustomizer web.ignoring().requestMatchers('/health') overrides anyRequest().authenticated()."""
    _write_files(
        tmp_path,
        {
            "pom.xml": _pom_boot("3.3.5"),
            "src/main/java/app/SecurityConfig.java": """
                package app;
                import org.springframework.context.annotation.*;
                import org.springframework.security.config.annotation.web.builders.HttpSecurity;
                import org.springframework.security.config.annotation.web.configuration.WebSecurityCustomizer;
                import org.springframework.security.web.SecurityFilterChain;

                @Configuration
                public class SecurityConfig {
                    @Bean
                    WebSecurityCustomizer webCustomizer() {
                        return web -> web.ignoring().requestMatchers("/health");
                    }
                    @Bean
                    SecurityFilterChain chain(HttpSecurity http) throws Exception {
                        return http.authorizeHttpRequests(auth -> auth
                            .anyRequest().authenticated()
                        ).build();
                    }
                }
            """,
            "src/main/java/app/Ctrl.java": """
                package app;
                import org.springframework.web.bind.annotation.*;
                @RestController
                public class Ctrl {
                    @GetMapping("/health") public void health() {}
                    @GetMapping("/secret") public void secret() {}
                }
            """,
        },
    )
    got = _index_and_fetch(tmp_path)
    assert got[("GET", "/health")][0] == "public"
    assert got[("GET", "/secret")][0] == "protected"


def test_http_method_scoped_permit_all(tmp_path: Path) -> None:
    """5. requestMatchers(HttpMethod.GET, '/posts/**').permitAll() allows GET while protecting POST/DELETE."""
    _write_files(
        tmp_path,
        {
            "pom.xml": _pom_boot("3.3.5"),
            "src/main/java/app/SecurityConfig.java": """
                package app;
                import org.springframework.context.annotation.*;
                import org.springframework.http.HttpMethod;
                import org.springframework.security.config.annotation.web.builders.HttpSecurity;
                import org.springframework.security.web.SecurityFilterChain;

                @Configuration
                public class SecurityConfig {
                    @Bean
                    SecurityFilterChain chain(HttpSecurity http) throws Exception {
                        return http.authorizeHttpRequests(auth -> auth
                            .requestMatchers(HttpMethod.GET, "/posts/**").permitAll()
                            .anyRequest().authenticated()
                        ).build();
                    }
                }
            """,
            "src/main/java/app/Ctrl.java": """
                package app;
                import org.springframework.web.bind.annotation.*;
                @RestController
                public class Ctrl {
                    @GetMapping("/posts/1") public void getPost() {}
                    @PostMapping("/posts") public void createPost() {}
                    @DeleteMapping("/posts/1") public void deletePost() {}
                }
            """,
        },
    )
    got = _index_and_fetch(tmp_path)
    assert got[("GET", "/posts/1")][0] == "public"
    assert got[("POST", "/posts")][0] == "protected"
    assert got[("DELETE", "/posts/1")][0] == "protected"


def test_custom_access_and_conditional_chain_not_determined(tmp_path: Path) -> None:
    """6. Custom .access(mgr) and conditional if (envFlag) { http.authorizeHttpRequests(...); } -> not_determined."""
    _write_files(
        tmp_path,
        {
            "pom.xml": _pom_boot("3.3.5"),
            "src/main/java/app/SecurityConfig.java": """
                package app;
                import org.springframework.context.annotation.*;
                import org.springframework.security.config.annotation.web.builders.HttpSecurity;
                import org.springframework.security.web.SecurityFilterChain;

                @Configuration
                public class SecurityConfig {
                    @Bean
                    SecurityFilterChain chain(HttpSecurity http, boolean envFlag) throws Exception {
                        if (envFlag) {
                            http.authorizeHttpRequests(auth -> auth
                                .requestMatchers("/a").access(customManager())
                                .anyRequest().authenticated()
                            );
                        }
                        return http.build();
                    }
                }
            """,
            "src/main/java/app/Ctrl.java": """
                package app;
                import org.springframework.web.bind.annotation.*;
                @RestController
                public class Ctrl {
                    @GetMapping("/a") public void a() {}
                    @GetMapping("/b") public void b() {}
                }
            """,
        },
    )
    got = _index_and_fetch(tmp_path)
    assert got[("GET", "/a")][0] == "not_determined"
    assert got[("GET", "/b")][0] == "not_determined"


def test_incremental_edit_equivalence_on_security_config(tmp_path: Path) -> None:
    """7. Editing SecurityConfig.java flips route protected -> public and matches cold index."""
    _write_files(
        tmp_path,
        {
            "pom.xml": _pom_boot("3.3.5"),
            "src/main/java/app/SecurityConfig.java": """
                package app;
                import org.springframework.context.annotation.*;
                import org.springframework.security.config.annotation.web.builders.HttpSecurity;
                import org.springframework.security.web.SecurityFilterChain;

                @Configuration
                public class SecurityConfig {
                    @Bean
                    SecurityFilterChain chain(HttpSecurity http) throws Exception {
                        return http.authorizeHttpRequests(auth -> auth
                            .anyRequest().authenticated()
                        ).build();
                    }
                }
            """,
            "src/main/java/app/Ctrl.java": """
                package app;
                import org.springframework.web.bind.annotation.*;
                @RestController
                public class Ctrl {
                    @GetMapping("/items") public void items() {}
                }
            """,
        },
    )
    assert _index_and_fetch(tmp_path)[("GET", "/items")][0] == "protected"

    (tmp_path / "src/main/java/app/SecurityConfig.java").write_text(
        """
            package app;
            import org.springframework.context.annotation.*;
            import org.springframework.security.config.annotation.web.builders.HttpSecurity;
            import org.springframework.security.web.SecurityFilterChain;

            @Configuration
            public class SecurityConfig {
                @Bean
                SecurityFilterChain chain(HttpSecurity http) throws Exception {
                    return http.authorizeHttpRequests(auth -> auth
                        .requestMatchers("/items").permitAll()
                        .anyRequest().authenticated()
                    ).build();
                }
            }
        """,
        encoding="utf-8",
    )
    inc = _index_and_fetch(tmp_path, force_full=False)
    assert inc[("GET", "/items")][0] == "public"
    cold = _index_and_fetch(tmp_path, force_full=True)
    assert inc == cold


def test_open_shapes_table_anonymous_roles_form_login_trailing_slash_head_unmatched(
    tmp_path: Path,
) -> None:
    """Every row of the adversarial open-shapes table stays non-protected (0 false-protected)."""
    _write_files(
        tmp_path,
        {
            "pom.xml": _pom_boot("2.7.18"),
            "src/main/java/app/SecurityConfig.java": """
                package app;
                import org.springframework.context.annotation.*;
                import org.springframework.http.HttpMethod;
                import org.springframework.security.config.annotation.web.builders.HttpSecurity;
                import org.springframework.security.web.SecurityFilterChain;

                @Configuration
                public class SecurityConfig {
                    @Bean
                    SecurityFilterChain chain(HttpSecurity http) throws Exception {
                        return http
                            .anonymous(a -> a.authorities("ROLE_USER"))
                            .formLogin(f -> f.loginPage("/form/login").permitAll())
                            .logout(l -> l.logoutUrl("/signout").permitAll())
                            .oauth2Login(o -> o.loginPage("/oauth-login").permitAll())
                            .authorizeHttpRequests(auth -> auth
                                .requestMatchers("/anon-any").hasAnyRole("USER", "ANONYMOUS")
                                .requestMatchers("/anon-single").hasRole("ANONYMOUS")
                                .requestMatchers("/role-user").hasRole("USER")
                                .antMatchers("/ant/x").authenticated()
                                .requestMatchers(HttpMethod.GET, "/get-only").authenticated()
                                .requestMatchers("/not-rule").not().authenticated()
                            ).build();
                    }
                }
            """,
            "src/main/java/app/Ctrl.java": """
                package app;
                import org.springframework.web.bind.annotation.*;
                @RestController
                public class Ctrl {
                    @GetMapping("/anon-any") public void a1() {}
                    @GetMapping("/anon-single") public void a2() {}
                    @GetMapping("/role-user") public void a3() {}
                    @GetMapping("/form/login") public void fl() {}
                    @GetMapping("/signout") public void lo() {}
                    @GetMapping("/oauth-login") public void oa() {}
                    @GetMapping("/ant/x") public void ax() {}
                    @GetMapping("/get-only") public void go() {}
                    @GetMapping("/not-rule") public void nr() {}
                    @GetMapping("/unmatched") public void um() {}
                }
            """,
        },
    )
    got = _index_and_fetch(tmp_path)
    for path in (
        "/anon-any",
        "/anon-single",
        "/role-user",
        "/form/login",
        "/signout",
        "/oauth-login",
        "/ant/x",
        "/get-only",
        "/not-rule",
        "/unmatched",
    ):
        assert got[("GET", path)][0] != "protected", f"{path} must not be protected"
    assert got[("GET", "/form/login")][0] == "public"
    assert got[("GET", "/signout")][0] == "public"
    assert got[("GET", "/oauth-login")][0] == "public"


def test_boot3_exact_ant_and_head_and_all_methods(tmp_path: Path) -> None:
    """Boot 3 protects exact Ant without trailing slash; GET needs HEAD; ALL needs every method."""
    _write_files(
        tmp_path,
        {
            "pom.xml": _pom_boot("3.3.5"),
            "src/main/java/app/SecurityConfig.java": """
                package app;
                import org.springframework.context.annotation.*;
                import org.springframework.http.HttpMethod;
                import org.springframework.security.config.annotation.web.builders.HttpSecurity;
                import org.springframework.security.web.SecurityFilterChain;

                @Configuration
                public class SecurityConfig {
                    @Bean
                    SecurityFilterChain chain(HttpSecurity http) throws Exception {
                        return http.authorizeHttpRequests(auth -> auth
                            .requestMatchers(HttpMethod.GET, "/get-no-head").authenticated()
                            .requestMatchers(HttpMethod.GET, "/get-with-head").authenticated()
                            .requestMatchers(HttpMethod.HEAD, "/get-with-head").authenticated()
                            .requestMatchers(HttpMethod.GET, "/all-partial").authenticated()
                            .requestMatchers("/ant/x").authenticated()
                            .anyRequest().permitAll()
                        ).build();
                    }
                }
            """,
            "src/main/java/app/Ctrl.java": """
                package app;
                import org.springframework.web.bind.annotation.*;
                @RestController
                public class Ctrl {
                    @GetMapping("/get-no-head") public void g1() {}
                    @GetMapping("/get-with-head") public void g2() {}
                    @RequestMapping("/all-partial") public void ap() {}
                    @PostMapping("/ant/x") public void ax() {}
                }
            """,
        },
    )
    got = _index_and_fetch(tmp_path)
    assert got[("GET", "/get-no-head")][0] == "not_determined"
    assert got[("GET", "/get-with-head")][0] == "protected"
    assert got[("ALL", "/all-partial")][0] == "not_determined"
    assert got[("POST", "/ant/x")][0] == "protected"


def test_profile_conditional_and_duplicate_order_and_outside_chain(tmp_path: Path) -> None:
    """@Profile/@Conditional* and missing/duplicate @Order yield not_determined; outside chain is public."""
    _write_files(
        tmp_path,
        {
            "pom.xml": _pom_boot("3.3.5"),
            "src/main/java/app/SecurityConfig.java": """
                package app;
                import org.springframework.context.annotation.*;
                import org.springframework.core.annotation.Order;
                import org.springframework.security.config.annotation.web.builders.HttpSecurity;
                import org.springframework.security.web.SecurityFilterChain;

                @Configuration
                public class SecurityConfig {
                    @Bean @Order(1) @Profile("dev")
                    SecurityFilterChain c1(HttpSecurity http) throws Exception {
                        return http.securityMatcher("/dev/**").authorizeHttpRequests(a -> a.anyRequest().authenticated()).build();
                    }
                    @Bean @Order(1)
                    SecurityFilterChain c2(HttpSecurity http) throws Exception {
                        return http.securityMatcher("/admin/**").authorizeHttpRequests(a -> a.anyRequest().authenticated()).build();
                    }
                }
            """,
            "src/main/java/app/Ctrl.java": """
                package app;
                import org.springframework.web.bind.annotation.*;
                @RestController
                public class Ctrl {
                    @GetMapping("/dev/x") public void dx() {}
                    @GetMapping("/admin/x") public void ax() {}
                    @GetMapping("/outside") public void ox() {}
                }
            """,
        },
    )
    got = _index_and_fetch(tmp_path)
    assert got[("GET", "/dev/x")][0] == "not_determined"
    assert got[("GET", "/admin/x")][0] == "not_determined"
    assert got[("GET", "/outside")][0] == "public"


def test_filters_and_entry_points_and_constants_and_literal_access(tmp_path: Path) -> None:
    """Safe filter/entry point/constants/formLogin-if/literal-access pass; unsafe filter/200-EP fail."""
    _write_files(
        tmp_path,
        {
            "pom.xml": _pom_boot("3.3.5"),
            "src/main/java/app/SafeFilter.java": """
                package app;
                import jakarta.servlet.*;
                import jakarta.servlet.http.*;
                import org.springframework.security.core.context.SecurityContextHolder;
                import org.springframework.web.filter.OncePerRequestFilter;
                public class SafeFilter extends OncePerRequestFilter {
                    protected void doFilterInternal(HttpServletRequest req, HttpServletResponse res, FilterChain fc) {
                        String tok = req.getHeader("Authorization");
                        if (tok != null) {
                            SecurityContextHolder.getContext().setAuthentication(null);
                        }
                    }
                }
            """,
            "src/main/java/app/SafeEp.java": """
                package app;
                import jakarta.servlet.http.*;
                import org.springframework.security.core.AuthenticationException;
                import org.springframework.security.web.AuthenticationEntryPoint;
                public class SafeEp implements AuthenticationEntryPoint {
                    public void commence(HttpServletRequest req, HttpServletResponse res, AuthenticationException ex) {
                        res.setStatus(401);
                    }
                }
            """,
            "src/main/java/app/SecurityConfig.java": """
                package app;
                import org.springframework.context.annotation.*;
                import org.springframework.http.HttpMethod;
                import org.springframework.security.config.annotation.web.builders.HttpSecurity;
                import org.springframework.security.web.SecurityFilterChain;
                import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;

                @Configuration
                public class SecurityConfig {
                    public static final String[] OPEN = {"/open-const"};
                    @Bean
                    SecurityFilterChain chain(HttpSecurity http, boolean flag) throws Exception {
                        http.authorizeHttpRequests(a -> a
                            .requestMatchers(HttpMethod.OPTIONS).permitAll()
                            .requestMatchers("/api/v1/auth/login").access(customMgr())
                            .requestMatchers(OPEN).permitAll()
                            .anyRequest().authenticated()
                        );
                        if (flag) {
                            http.formLogin(f -> f.loginPage("/opt-login").permitAll());
                        }
                        http.addFilterBefore(new SafeFilter(), UsernamePasswordAuthenticationFilter.class);
                        http.exceptionHandling(e -> e.authenticationEntryPoint(new SafeEp()));
                        return http.build();
                    }
                }
            """,
            "src/main/java/app/Ctrl.java": """
                package app;
                import org.springframework.web.bind.annotation.*;
                @RestController
                public class Ctrl {
                    @GetMapping("/open-const") public void oc() {}
                    @GetMapping("/opt-login") public void ol() {}
                    @GetMapping("/api/v1/auth/login") public void lg() {}
                    @GetMapping("/api/v1/items") public void it() {}
                }
            """,
        },
    )
    got = _index_and_fetch(tmp_path)
    assert got[("GET", "/open-const")][0] == "public"
    assert got[("GET", "/opt-login")][0] == "public"
    assert got[("GET", "/api/v1/auth/login")][0] == "not_determined"
    assert got[("GET", "/api/v1/items")][0] == "protected"

    # Unsafe filter (unconditional setAuthentication) and 200 entry point both void the chain.
    (tmp_path / "src/main/java/app/SafeFilter.java").write_text(
        """
        package app;
        import jakarta.servlet.*;
        import jakarta.servlet.http.*;
        import org.springframework.security.core.context.SecurityContextHolder;
        import org.springframework.web.filter.OncePerRequestFilter;
        public class SafeFilter extends OncePerRequestFilter {
            protected void doFilterInternal(HttpServletRequest req, HttpServletResponse res, FilterChain fc) {
                SecurityContextHolder.getContext().setAuthentication(null);
            }
        }
        """,
        encoding="utf-8",
    )
    assert _index_and_fetch(tmp_path)[("GET", "/api/v1/items")][0] == "not_determined"

    (tmp_path / "src/main/java/app/SafeEp.java").write_text(
        """
        package app;
        import jakarta.servlet.http.*;
        import org.springframework.security.core.AuthenticationException;
        import org.springframework.security.web.AuthenticationEntryPoint;
        public class SafeEp implements AuthenticationEntryPoint {
            public void commence(HttpServletRequest req, HttpServletResponse res, AuthenticationException ex) {
                res.setStatus(HttpServletResponse.SC_OK);
            }
        }
        """,
        encoding="utf-8",
    )
    assert _index_and_fetch(tmp_path)[("GET", "/api/v1/items")][0] == "not_determined"


def test_incremental_edit_controller_preserves_chain_verdict(tmp_path: Path) -> None:
    """Editing a controller or constant file preserves SecurityFilterChain verdicts on incremental re-index."""
    _write_files(
        tmp_path,
        {
            "pom.xml": _pom_boot("3.3.5"),
            "src/main/java/app/Routes.java": """
                package app;
                public class Routes {
                    public static final String PUB = "/public/**";
                }
            """,
            "src/main/java/app/SecurityConfig.java": """
                package app;
                import org.springframework.context.annotation.*;
                import org.springframework.security.config.annotation.web.builders.HttpSecurity;
                import org.springframework.security.web.SecurityFilterChain;
                @Configuration
                public class SecurityConfig {
                    @Bean
                    SecurityFilterChain chain(HttpSecurity http) throws Exception {
                        return http.authorizeHttpRequests(auth -> auth
                            .requestMatchers(Routes.PUB).permitAll()
                            .anyRequest().authenticated()
                        ).build();
                    }
                }
            """,
            "src/main/java/app/Ctrl.java": """
                package app;
                import org.springframework.web.bind.annotation.*;
                @RestController
                public class Ctrl {
                    @GetMapping("/public/ping") public void ping() {}
                    @GetMapping("/private/a") public void a() {}
                }
            """,
        },
    )
    assert _index_and_fetch(tmp_path, force_full=True)[("GET", "/private/a")][0] == "protected"

    # Edit only the controller (add a new route); incremental must match cold.
    (tmp_path / "src/main/java/app/Ctrl.java").write_text(
        """
        package app;
        import org.springframework.web.bind.annotation.*;
        @RestController
        public class Ctrl {
            @GetMapping("/public/ping") public void ping() {}
            @GetMapping("/private/a") public void a() {}
            @GetMapping("/private/b") public void b() {}
        }
        """,
        encoding="utf-8",
    )
    inc = _index_and_fetch(tmp_path, force_full=False)
    cold = _index_and_fetch(tmp_path, force_full=True)
    assert inc == cold
    assert inc[("GET", "/public/ping")][0] == "public"
    assert inc[("GET", "/private/b")][0] == "protected"

    # Edit only the constant file; incremental must widen and match cold.
    (tmp_path / "src/main/java/app/Routes.java").write_text(
        """
        package app;
        public class Routes {
            public static final String PUB = "/other/**";
        }
        """,
        encoding="utf-8",
    )
    inc2 = _index_and_fetch(tmp_path, force_full=False)
    cold2 = _index_and_fetch(tmp_path, force_full=True)
    assert inc2 == cold2
    assert inc2[("GET", "/public/ping")][0] == "protected"


def test_unrecognized_scope_matcher_marks_not_determined(tmp_path: Path) -> None:
    """http.securityMatchers(...) marks scope unreadable so unrelated routes are not false-protected."""
    _write_files(
        tmp_path,
        {
            "pom.xml": _pom_boot("3.3.5"),
            "src/main/java/app/SecurityConfig.java": """
                package app;
                import org.springframework.context.annotation.*;
                import org.springframework.security.config.annotation.web.builders.HttpSecurity;
                import org.springframework.security.web.SecurityFilterChain;
                @Configuration
                public class SecurityConfig {
                    @Bean
                    SecurityFilterChain chain(HttpSecurity http) throws Exception {
                        return http.securityMatchers(m -> m.requestMatchers("/admin/**"))
                            .authorizeHttpRequests(a -> a.anyRequest().authenticated())
                            .build();
                    }
                }
            """,
            "src/main/java/app/Ctrl.java": """
                package app;
                import org.springframework.web.bind.annotation.*;
                @RestController
                public class Ctrl {
                    @GetMapping("/public/health") public void h() {}
                }
            """,
        },
    )
    assert _index_and_fetch(tmp_path)[("GET", "/public/health")][0] == "not_determined"


def test_fluent_noarg_builders_form_login_and_exception_handling(tmp_path: Path) -> None:
    """Boot 2 fluent no-arg formLogin() and exceptionHandling() up to .and() are honored."""
    _write_files(
        tmp_path,
        {
            "pom.xml": _pom_boot("2.7.18"),
            "src/main/java/app/SecurityConfig.java": """
                package app;
                import org.springframework.context.annotation.*;
                import org.springframework.security.config.annotation.web.builders.HttpSecurity;
                import org.springframework.security.config.annotation.web.configuration.WebSecurityConfigurerAdapter;
                @Configuration
                public class SecurityConfig extends WebSecurityConfigurerAdapter {
                    protected void configure(HttpSecurity http) throws Exception {
                        http.formLogin().loginPage("/login").permitAll()
                            .and()
                            .authorizeRequests().anyRequest().authenticated();
                    }
                }
            """,
            "src/main/java/app/Ctrl.java": """
                package app;
                import org.springframework.web.bind.annotation.*;
                @RestController
                public class Ctrl {
                    @GetMapping("/login") public void login() {}
                    @GetMapping("/items") public void items() {}
                }
            """,
        },
    )
    got = _index_and_fetch(tmp_path)
    assert got[("GET", "/login")][0] == "public"
    assert got[("GET", "/items")][0] == "protected"

    # Fluent exceptionHandling() with a 200 entry point voids the chain.
    (tmp_path / "src/main/java/app/Custom200Ep.java").write_text(
        """
        package app;
        import javax.servlet.http.*;
        import org.springframework.security.core.AuthenticationException;
        import org.springframework.security.web.AuthenticationEntryPoint;
        public class Custom200Ep implements AuthenticationEntryPoint {
            public void commence(HttpServletRequest req, HttpServletResponse res, AuthenticationException ex) {
                res.setStatus(HttpServletResponse.SC_OK);
            }
        }
        """,
        encoding="utf-8",
    )
    (tmp_path / "src/main/java/app/SecurityConfig.java").write_text(
        """
        package app;
        import org.springframework.context.annotation.*;
        import org.springframework.security.config.annotation.web.builders.HttpSecurity;
        import org.springframework.security.config.annotation.web.configuration.WebSecurityConfigurerAdapter;
        @Configuration
        public class SecurityConfig extends WebSecurityConfigurerAdapter {
            protected void configure(HttpSecurity http) throws Exception {
                http.exceptionHandling().authenticationEntryPoint(new Custom200Ep())
                    .and()
                    .authorizeRequests().anyRequest().authenticated();
            }
        }
        """,
        encoding="utf-8",
    )
    assert _index_and_fetch(tmp_path)[("GET", "/items")][0] == "not_determined"


def test_boot2_trailing_slash_mixed_and_pathvar_ant_matchers(tmp_path: Path) -> None:
    """Boot 2 antMatchers mixing exact+wildcard or using {id} still enforce trailing-slash soundness."""
    _write_files(
        tmp_path,
        {
            "pom.xml": _pom_boot("2.7.18"),
            "src/main/java/app/SecurityConfig.java": """
                package app;
                import org.springframework.context.annotation.*;
                import org.springframework.security.config.annotation.web.builders.HttpSecurity;
                import org.springframework.security.config.annotation.web.configuration.WebSecurityConfigurerAdapter;
                @Configuration
                public class SecurityConfig extends WebSecurityConfigurerAdapter {
                    protected void configure(HttpSecurity http) throws Exception {
                        http.authorizeRequests()
                            .antMatchers("/admin/secret", "/other/**").authenticated()
                            .antMatchers("/articles/{id}").authenticated()
                            .anyRequest().permitAll();
                    }
                }
            """,
            "src/main/java/app/Ctrl.java": """
                package app;
                import org.springframework.web.bind.annotation.*;
                @RestController
                public class Ctrl {
                    @GetMapping("/admin/secret") public void sec() {}
                    @GetMapping("/articles/{id}") public void art() {}
                    @GetMapping("/other/foo") public void oth() {}
                }
            """,
        },
    )
    got = _index_and_fetch(tmp_path)
    assert got[("GET", "/admin/secret")][0] == "not_determined"
    assert got[("GET", "/articles/{id}")][0] == "not_determined"
    assert got[("GET", "/other/foo")][0] == "protected"


def test_filter_guard_rejects_unnegated_blank_disjunction_and_helper_set_auth(
    tmp_path: Path,
) -> None:
    """Unsafe filter guards (unnegated isBlank, || disjunction, helper setAuthentication) void the chain."""
    _write_files(
        tmp_path,
        {
            "pom.xml": _pom_boot("3.3.5"),
            "src/main/java/app/SecurityConfig.java": """
                package app;
                import org.springframework.context.annotation.*;
                import org.springframework.security.config.annotation.web.builders.HttpSecurity;
                import org.springframework.security.web.SecurityFilterChain;
                import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;
                @Configuration
                public class SecurityConfig {
                    @Bean
                    SecurityFilterChain chain(HttpSecurity http) throws Exception {
                        return http.addFilterBefore(new BadFilter(), UsernamePasswordAuthenticationFilter.class)
                            .authorizeHttpRequests(a -> a.anyRequest().authenticated())
                            .build();
                    }
                }
            """,
            "src/main/java/app/Ctrl.java": """
                package app;
                import org.springframework.web.bind.annotation.*;
                @RestController
                public class Ctrl {
                    @GetMapping("/items") public void items() {}
                }
            """,
        },
    )
    filter_path = tmp_path / "src/main/java/app/BadFilter.java"
    for body in (
        """
        String tok = req.getHeader("Authorization");
        if (tok.isBlank()) {
            SecurityContextHolder.getContext().setAuthentication(null);
        }
        """,
        """
        String tok = req.getHeader("Authorization");
        boolean devMode = true;
        if (devMode || StringUtils.hasText(tok)) {
            SecurityContextHolder.getContext().setAuthentication(null);
        }
        """,
        """
        String tok = req.getHeader("Authorization");
        if (tok != null) {
            SecurityContextHolder.getContext().setAuthentication(null);
        }
        """,
    ):
        extra = (
            "void helper() { SecurityContextHolder.getContext().setAuthentication(null); }"
            if "tok != null" in body
            else ""
        )
        filter_path.write_text(
            f"""
            package app;
            import jakarta.servlet.*;
            import jakarta.servlet.http.*;
            import org.springframework.security.core.context.SecurityContextHolder;
            import org.springframework.util.StringUtils;
            import org.springframework.web.filter.OncePerRequestFilter;
            public class BadFilter extends OncePerRequestFilter {{
                protected void doFilterInternal(HttpServletRequest req, HttpServletResponse res, FilterChain fc) {{
                    {body}
                }}
                {extra}
            }}
            """,
            encoding="utf-8",
        )
        assert _index_and_fetch(tmp_path)[("GET", "/items")][0] == "not_determined"


def test_websecurity_ignoring_any_request_regex_and_no_chains(tmp_path: Path) -> None:
    """WebSecurityCustomizer with no chains leaves non-ignored routes not_determined; regexMatchers voids, anyRequest opens."""
    _write_files(
        tmp_path,
        {
            "pom.xml": _pom_boot("3.3.5"),
            "src/main/java/app/SecurityConfig.java": """
                package app;
                import org.springframework.context.annotation.*;
                import org.springframework.security.config.annotation.web.configuration.WebSecurityCustomizer;
                @Configuration
                public class SecurityConfig {
                    @Bean
                    WebSecurityCustomizer ignoring() {
                        return web -> web.ignoring().requestMatchers("/health");
                    }
                }
            """,
            "src/main/java/app/Ctrl.java": """
                package app;
                import org.springframework.web.bind.annotation.*;
                @RestController
                public class Ctrl {
                    @GetMapping("/health") public void h() {}
                    @GetMapping("/private") public void p() {}
                }
            """,
        },
    )
    got = _index_and_fetch(tmp_path)
    assert got[("GET", "/health")][0] == "public"
    assert got[("GET", "/private")][0] == "not_determined"

    # regexMatchers in ignoring() makes ignoring unreadable.
    (tmp_path / "src/main/java/app/SecurityConfig.java").write_text(
        """
        package app;
        import org.springframework.context.annotation.*;
        import org.springframework.security.config.annotation.web.configuration.WebSecurityCustomizer;
        @Configuration
        public class SecurityConfig {
            @Bean
            WebSecurityCustomizer ignoring() {
                return web -> web.ignoring().regexMatchers("/health.*");
            }
        }
        """,
        encoding="utf-8",
    )
    assert _index_and_fetch(tmp_path)[("GET", "/health")][0] == "not_determined"

    # anyRequest() in ignoring() marks all routes public.
    (tmp_path / "src/main/java/app/SecurityConfig.java").write_text(
        """
        package app;
        import org.springframework.context.annotation.*;
        import org.springframework.security.config.annotation.web.configuration.WebSecurityCustomizer;
        @Configuration
        public class SecurityConfig {
            @Bean
            WebSecurityCustomizer ignoring() {
                return web -> web.ignoring().anyRequest();
            }
        }
        """,
        encoding="utf-8",
    )
    assert _index_and_fetch(tmp_path)[("GET", "/private")][0] == "public"


def test_ast_comments_do_not_break_chain_parsing(tmp_path: Path) -> None:
    """Line and block comments inside authorizeHttpRequests blocks and calls do not break parsing."""
    _write_files(
        tmp_path,
        {
            "pom.xml": _pom_boot("3.3.5"),
            "src/main/java/app/SecurityConfig.java": """
                package app;
                import org.springframework.context.annotation.*;
                import org.springframework.security.config.annotation.web.builders.HttpSecurity;
                import org.springframework.security.web.SecurityFilterChain;
                @Configuration
                public class SecurityConfig {
                    @Bean
                    SecurityFilterChain chain(HttpSecurity http) throws Exception {
                        return /* chain */ http.authorizeHttpRequests(auth -> {
                            // allow public endpoint
                            auth.requestMatchers(/* inline */ "/open").permitAll();
                            /* protect the rest */
                            auth.anyRequest().authenticated();
                        }).build();
                    }
                }
            """,
            "src/main/java/app/Ctrl.java": """
                package app;
                import org.springframework.web.bind.annotation.*;
                @RestController
                public class Ctrl {
                    @GetMapping("/open") public void open() {}
                    @GetMapping("/priv") public void priv() {}
                }
            """,
        },
    )
    got = _index_and_fetch(tmp_path)
    assert got[("GET", "/open")][0] == "public"
    assert got[("GET", "/priv")][0] == "protected"


def test_websecurity_ignoring_respects_http_methods(tmp_path: Path) -> None:
    """Method-scoped web.ignoring() only ignores matching HTTP methods and handles GET+HEAD/ALL."""
    _write_files(
        tmp_path,
        {
            "pom.xml": _pom_boot("3.3.5"),
            "src/main/java/app/SecurityConfig.java": """
                package app;
                import org.springframework.context.annotation.*;
                import org.springframework.http.HttpMethod;
                import org.springframework.security.config.annotation.web.builders.HttpSecurity;
                import org.springframework.security.config.annotation.web.configuration.WebSecurityCustomizer;
                import org.springframework.security.web.SecurityFilterChain;
                import org.springframework.security.web.util.matcher.AntPathRequestMatcher;
                @Configuration
                public class SecurityConfig {
                    @Bean
                    WebSecurityCustomizer ignoring() {
                        return web -> web.ignoring()
                            .requestMatchers(HttpMethod.OPTIONS, "/**")
                            .requestMatchers(HttpMethod.HEAD, "/head-only")
                            .requestMatchers(new AntPathRequestMatcher("/health", "GET"));
                    }
                    @Bean
                    SecurityFilterChain chain(HttpSecurity http) throws Exception {
                        return http.authorizeHttpRequests(a -> a.anyRequest().authenticated()).build();
                    }
                }
            """,
            "src/main/java/app/Ctrl.java": """
                package app;
                import org.springframework.web.bind.annotation.*;
                @RestController
                public class Ctrl {
                    @RequestMapping(value = "/opts", method = RequestMethod.OPTIONS) public void opts() {}
                    @PostMapping("/admin/users") public void create() {}
                    @GetMapping("/admin/users") public void list() {}
                    @RequestMapping("/any") public void any() {}
                    @GetMapping("/head-only") public void headOnly() {}
                    @GetMapping("/health") public void getHealth() {}
                    @PostMapping("/health") public void postHealth() {}
                }
            """,
        },
    )
    got = _index_and_fetch(tmp_path)
    assert got[("OPTIONS", "/opts")][0] == "public"
    assert got[("POST", "/admin/users")][0] == "protected"
    assert got[("GET", "/admin/users")][0] == "protected"
    assert got[("ALL", "/any")][0] == "not_determined"
    assert got[("GET", "/head-only")][0] == "not_determined"
    assert got[("GET", "/health")][0] == "public"
    assert got[("POST", "/health")][0] == "protected"


def test_filter_guard_rejects_negated_positive_ops(tmp_path: Path) -> None:
    """Negated positive checks like !StringUtils.hasText(tok) void the chain while positive passes."""
    _write_files(
        tmp_path,
        {
            "pom.xml": _pom_boot("3.3.5"),
            "src/main/java/app/SecurityConfig.java": """
                package app;
                import org.springframework.context.annotation.*;
                import org.springframework.security.config.annotation.web.builders.HttpSecurity;
                import org.springframework.security.web.SecurityFilterChain;
                import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;
                @Configuration
                public class SecurityConfig {
                    @Bean
                    SecurityFilterChain chain(HttpSecurity http) throws Exception {
                        return http.addFilterBefore(new NegFilter(), UsernamePasswordAuthenticationFilter.class)
                            .authorizeHttpRequests(a -> a.anyRequest().authenticated())
                            .build();
                    }
                }
            """,
            "src/main/java/app/Ctrl.java": """
                package app;
                import org.springframework.web.bind.annotation.*;
                @RestController
                public class Ctrl {
                    @GetMapping("/items") public void items() {}
                }
            """,
        },
    )
    filter_path = tmp_path / "src/main/java/app/NegFilter.java"
    for cond in (
        "!StringUtils.hasText(tok)",
        "!StringUtils.hasLength(tok)",
        "!java.util.Optional.ofNullable(tok).isPresent()",
        "!java.util.Objects.nonNull(tok)",
        "!(tok != null)",
        "!(tok != null && !tok.isBlank())",
    ):
        filter_path.write_text(
            f"""
            package app;
            import jakarta.servlet.*;
            import jakarta.servlet.http.*;
            import org.springframework.security.core.context.SecurityContextHolder;
            import org.springframework.util.StringUtils;
            import org.springframework.web.filter.OncePerRequestFilter;
            public class NegFilter extends OncePerRequestFilter {{
                protected void doFilterInternal(HttpServletRequest req, HttpServletResponse res, FilterChain fc) {{
                    String tok = req.getHeader("Authorization");
                    if ({cond}) {{
                        SecurityContextHolder.getContext().setAuthentication(null);
                    }}
                }}
            }}
            """,
            encoding="utf-8",
        )
        assert _index_and_fetch(tmp_path)[("GET", "/items")][0] == "not_determined"

    # Positive check still proves the filter safe.
    filter_path.write_text(
        """
        package app;
        import jakarta.servlet.*;
        import jakarta.servlet.http.*;
        import org.springframework.security.core.context.SecurityContextHolder;
        import org.springframework.util.StringUtils;
        import org.springframework.web.filter.OncePerRequestFilter;
        public class NegFilter extends OncePerRequestFilter {
            protected void doFilterInternal(HttpServletRequest req, HttpServletResponse res, FilterChain fc) {
                String tok = req.getHeader("Authorization");
                if (StringUtils.hasText(tok)) {
                    SecurityContextHolder.getContext().setAuthentication(null);
                }
            }
        }
        """,
        encoding="utf-8",
    )
    assert _index_and_fetch(tmp_path)[("GET", "/items")][0] == "protected"


def test_walk_stmt_inspects_local_decls_try_catch_and_loops(tmp_path: Path) -> None:
    """Calls in local variable initializers, try/catch, and loops are not silently dropped."""
    _write_files(
        tmp_path,
        {
            "pom.xml": _pom_boot("3.3.5"),
            "src/main/java/app/GuestAuthFilter.java": """
                package app;
                import jakarta.servlet.*;
                import jakarta.servlet.http.*;
                import org.springframework.security.core.context.SecurityContextHolder;
                import org.springframework.web.filter.OncePerRequestFilter;
                public class GuestAuthFilter extends OncePerRequestFilter {
                    protected void doFilterInternal(HttpServletRequest req, HttpServletResponse res, FilterChain fc) {
                        SecurityContextHolder.getContext().setAuthentication(null);
                    }
                }
            """,
            "src/main/java/app/Ctrl.java": """
                package app;
                import org.springframework.web.bind.annotation.*;
                @RestController
                public class Ctrl {
                    @GetMapping("/items") public void items() {}
                }
            """,
        },
    )
    cfg = tmp_path / "src/main/java/app/SecurityConfig.java"
    for body in (
        """
        HttpSecurity configured = http.addFilterBefore(new GuestAuthFilter(), UsernamePasswordAuthenticationFilter.class);
        configured.authorizeHttpRequests(a -> a.anyRequest().authenticated());
        return configured.build();
        """,
        """
        http.authorizeHttpRequests(a -> a.anyRequest().authenticated());
        try {
            http.addFilterBefore(new GuestAuthFilter(), UsernamePasswordAuthenticationFilter.class);
        } catch (Exception e) {}
        return http.build();
        """,
        """
        for (int i = 0; i < 1; i++) {
            http.authorizeHttpRequests(a -> a.anyRequest().authenticated());
        }
        return http.build();
        """,
    ):
        cfg.write_text(
            f"""
            package app;
            import org.springframework.context.annotation.*;
            import org.springframework.security.config.annotation.web.builders.HttpSecurity;
            import org.springframework.security.web.SecurityFilterChain;
            import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;
            @Configuration
            public class SecurityConfig {{
                @Bean
                SecurityFilterChain chain(HttpSecurity http) throws Exception {{
                    {body}
                }}
            }}
            """,
            encoding="utf-8",
        )
        assert _index_and_fetch(tmp_path)[("GET", "/items")][0] == "not_determined"


def test_boot2_exact_chain_scope_trailing_slash_soundness(tmp_path: Path) -> None:
    """Boot 2 exact http.antMatcher('/admin/secret') fails trailing-slash soundness while /** stays protected."""
    _write_files(
        tmp_path,
        {
            "pom.xml": _pom_boot("2.7.18"),
            "src/main/java/app/SecurityConfig.java": """
                package app;
                import org.springframework.context.annotation.*;
                import org.springframework.core.annotation.Order;
                import org.springframework.security.config.annotation.web.builders.HttpSecurity;
                import org.springframework.security.config.annotation.web.configuration.WebSecurityConfigurerAdapter;
                @Configuration
                public class SecurityConfig {
                    @Configuration @Order(1)
                    public static class ExactScopeCfg extends WebSecurityConfigurerAdapter {
                        protected void configure(HttpSecurity http) throws Exception {
                            http.antMatcher("/admin/secret")
                                .authorizeRequests().anyRequest().authenticated();
                        }
                    }
                    @Configuration @Order(2)
                    public static class WildcardScopeCfg extends WebSecurityConfigurerAdapter {
                        protected void configure(HttpSecurity http) throws Exception {
                            http.antMatcher("/other/**")
                                .authorizeRequests().anyRequest().authenticated();
                        }
                    }
                }
            """,
            "src/main/java/app/Ctrl.java": """
                package app;
                import org.springframework.web.bind.annotation.*;
                @RestController
                public class Ctrl {
                    @GetMapping("/admin/secret") public void sec() {}
                    @GetMapping("/other/users") public void oth() {}
                }
            """,
        },
    )
    got = _index_and_fetch(tmp_path)
    assert got[("GET", "/admin/secret")][0] == "not_determined"
    assert got[("GET", "/other/users")][0] == "protected"
