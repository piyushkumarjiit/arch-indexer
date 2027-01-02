"""Language-agnostic Tier 2 fact extractor (spec §4.5 ``facts``, slices 2–3).

``extract_facts`` runs the per-language tree-sitter query in ``queries/<language>.scm`` and
walks declarations/imports to emit ``facts`` rows:

* ``call`` - every call or constructor call, with its arguments classified as
  ``literal`` / ``ref`` / ``inline_callable`` / ``other``;
* ``decorator`` - every decorator or annotation with its arguments and target symbol line;
* ``register`` - a ``call`` that passes a callable (an inline lambda/arrow/function, or a
  reference that resolves to an in-repo symbol), so callbacks become ``registers`` edges;
* ``compare`` - comparisons symmetric in ``@lhs``/``@literal`` normalized to
  ``op_kind`` in ``{eq, prefix, regex}`` plus enclosing ``if`` guard metadata;
* ``import`` - absolute imports with ``canonical_root``;
* ``literal_const`` - module/class-level string constants (and URL prefix helpers);
* ``inherits`` - base classes/interfaces declared on in-repo types.

Only real syntax nodes are matched, so a call spelled inside a comment or a string
literal never yields a fact. Columns are 0-based code-point indexes.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable, Mapping
from collections.abc import Set as AbstractSet
from functools import cache
from pathlib import Path
from typing import Any

import tree_sitter_c_sharp as tscsharp
import tree_sitter_go as tsgo
import tree_sitter_java as tsjava
import tree_sitter_python as tspython
import tree_sitter_rust as tsrust
import tree_sitter_typescript as tstypescript
from tree_sitter import Language, Node, Query

from arch_indexer.core.js_url import resolve_url_expr
from arch_indexer.core.packages import canonical_root
from arch_indexer.facts.columns import LineColumns

_QUERY_DIR = Path(__file__).parent / "queries"
_MAX_TEXT = 200
_SELF_NAMES = frozenset({"self", "cls", "this"})

_PY_LITERALS = frozenset(
    {"string", "concatenated_string", "integer", "float", "true", "false", "none", "ellipsis"}
)
_TS_LITERALS = frozenset(
    {"string", "number", "true", "false", "null", "undefined", "regex", "template_string"}
)
_GO_LITERALS = frozenset(
    {
        "interpreted_string_literal",
        "raw_string_literal",
        "rune_literal",
        "int_literal",
        "float_literal",
        "imaginary_literal",
        "true",
        "false",
        "nil",
    }
)
_RUST_LITERALS = frozenset(
    {
        "string_literal",
        "raw_string_literal",
        "char_literal",
        "integer_literal",
        "float_literal",
        "boolean_literal",
    }
)
_FUNCTION_VALUES = frozenset(
    {"arrow_function", "function_expression", "function", "generator_function"}
)

_CLASS_NODES = {
    "python": frozenset({"class_definition"}),
    "typescript": frozenset(
        {"class_declaration", "abstract_class_declaration", "interface_declaration"}
    ),
    "java": frozenset(
        {"class_declaration", "interface_declaration", "record_declaration", "enum_declaration"}
    ),
    "csharp": frozenset(
        {
            "class_declaration",
            "interface_declaration",
            "struct_declaration",
            "record_declaration",
            "enum_declaration",
        }
    ),
    "go": frozenset({"type_spec"}),
    "rust": frozenset({"struct_item", "enum_item", "trait_item"}),
}
_FUNCTION_NODES = {
    "python": frozenset({"function_definition"}),
    "typescript": frozenset(
        {"function_declaration", "generator_function_declaration", "method_definition"}
    ),
    "java": frozenset({"method_declaration", "constructor_declaration"}),
    "csharp": frozenset({"method_declaration", "constructor_declaration"}),
    "go": frozenset({"function_declaration", "method_declaration"}),
    "rust": frozenset({"function_item"}),
}
_COMPARE_METHOD_OPS = {
    "startswith": "prefix",
    "startsWith": "prefix",
    "StartsWith": "prefix",
    "equals": "eq",
    "Equals": "eq",
    "equalsIgnoreCase": "eq",
    "contentEquals": "eq",
    "exec": "regex",
    "test": "regex",
    "match": "regex",
    "Match": "regex",
    "IsMatch": "regex",
    "matches": "regex",
    "search": "regex",
}
_EQ_OPERATORS = frozenset({"==", "==="})


# Wrappers around a call target. tree-sitter-typescript parses ``await f<T>(x)`` as
# ``call_expression(function: await_expression(f), type_arguments, arguments)``.
_CALLEE_WRAPPER_TYPES = (
    "parenthesized_expression",
    "non_null_expression",
    "as_expression",
    "await_expression",
)

_TS_EXPR_WRAPPER_TYPES = frozenset(
    {
        "as_expression",
        "satisfies_expression",
        "non_null_expression",
        "type_assertion",
        "parenthesized_expression",
    }
)


def callee_token_node(node: Node) -> Node:
    """Return the identifier token node for a call target expression."""
    cur = node
    while cur.type in _CALLEE_WRAPPER_TYPES:
        inner = cur.child_by_field_name("expression")
        if inner is None:
            named = cur.named_children
            if not named:
                break
            inner = named[0]
        cur = inner
    if cur.type == "member_expression":
        prop = cur.child_by_field_name("property")
        if prop is not None:
            return prop
    return cur


@cache
def _language(key: str) -> Language:
    if key == "python":
        return Language(tspython.language())
    if key == "tsx":
        return Language(tstypescript.language_tsx())
    if key == "typescript":
        return Language(tstypescript.language_typescript())
    if key == "go":
        return Language(tsgo.language())
    if key == "rust":
        return Language(tsrust.language())
    if key == "csharp":
        return Language(tscsharp.language())
    return Language(tsjava.language())


@cache
def _query(key: str) -> Query:
    scm = "typescript" if key == "tsx" else key
    return _language(key).query((_QUERY_DIR / f"{scm}.scm").read_text(encoding="utf-8"))


def _grammar_key(language: str, rel_path: str) -> str | None:
    if language == "typescript":
        return "tsx" if rel_path.endswith((".tsx", ".jsx", ".js", ".mjs", ".cjs")) else "typescript"
    return language if language in ("python", "java", "go", "rust", "csharp") else None


def _text(node: Node | None, source: bytes) -> str:
    if node is None:
        return ""
    return source[node.start_byte : node.end_byte].decode("utf-8", errors="replace")


def _text_without_comments(node: Node, source: bytes) -> str:
    """Return ``node`` source text with comment nodes removed.

    Compacting drops newlines, so a ``//`` line comment would otherwise swallow the rest of
    the expression for any downstream parser of the stored text.
    """
    spans: list[tuple[int, int]] = []
    stack = [node]
    while stack:
        cur = stack.pop()
        if cur.type == "comment":
            spans.append((cur.start_byte, cur.end_byte))
            continue
        stack.extend(cur.children)
    if not spans:
        return _text(node, source)
    parts: list[bytes] = []
    pos = node.start_byte
    for start, end in sorted(spans):
        parts.append(source[pos:start])
        pos = end
    parts.append(source[pos : node.end_byte])
    return b" ".join(parts).decode("utf-8", errors="replace")


def _compact(text: str) -> str:
    return re.sub(r"\s+", "", text)[:_MAX_TEXT]


def _strip_generics(text: str) -> str:
    previous = None
    while previous != text:
        previous = text
        text = re.sub(r"<[^<>]*>", "", text)
    return text.strip()


def _unquote_string(text: str) -> str | None:
    """Return unquoted content for simple string literals, else None."""
    s = text.strip()
    if len(s) >= 2 and s[0] in ("'", '"') and s[-1] == s[0]:
        if s.startswith(('"""', "'''")) and len(s) >= 6:
            return s[3:-3]
        return s[1:-1]
    if len(s) >= 3 and s[0] in ("r", "R", "u", "U") and s[1] in ("'", '"') and s[-1] == s[1]:
        return s[2:-1]
    if len(s) >= 2 and s[0] == "`" and s[-1] == "`" and "${" not in s:
        return s[1:-1]
    return None


def _string_literal_value(node: Node | None, source: bytes, language: str) -> str | None:
    if node is None:
        return None
    if node.type in (
        "string",
        "string_literal",
        "template_string",
        "interpreted_string_literal",
        "raw_string_literal",
    ):
        return _unquote_string(_text(node, source))
    return None


def _go_default_pkg_name(import_path: str) -> str:
    """Derive the default Go package identifier from an import path."""
    parts = [p for p in import_path.strip("/").split("/") if p]
    if not parts:
        return ""
    last = parts[-2] if len(parts) > 1 and re.fullmatch(r"v\d+", parts[-1]) else parts[-1]
    return re.sub(r"\.v\d+$", "", last)


def _go_unwrap_type(node: Node | None, source: bytes) -> str:
    """Strip leading pointer/slice/generic markers from a Go type or composite expression."""
    if node is None:
        return ""
    txt = _compact(_text(node, source)).lstrip("*&")
    return re.sub(r"\[.*\]$", "", txt)


def _go_receiver_type(method_node: Node, source: bytes) -> str:
    """Return the receiver base type name of a Go ``method_declaration``."""
    recv_list = method_node.child_by_field_name("receiver")
    if recv_list is None:
        return ""
    for param in recv_list.named_children:
        if param.type == "parameter_declaration":
            type_node = param.child_by_field_name("type")
            if type_node is not None:
                return _go_unwrap_type(type_node, source).rsplit(".", 1)[-1]
    return ""


def _regex_literal_value(node: Node | None, source: bytes) -> str | None:
    if node is None or node.type != "regex":
        return None
    return _text(node, source)


_RUST_TRANSPARENT_WRAPPERS = frozenset(
    {
        "Arc",
        "Box",
        "Rc",
        "State",
        "Extension",
        "Data",
        "Option",
        "Result",
        "Mutex",
        "RwLock",
        "Pin",
        "Cow",
        "Weak",
    }
)
_RUST_CHAIN_WRAPPERS = frozenset(
    {
        "as_ref()",
        "as_mut()",
        "as_deref()",
        "lock()",
        "read()",
        "write()",
        "await",
        "clone()",
        "unwrap()",
    }
)


def _rust_unwrap_type(
    node: Node | None,
    source: bytes,
    *,
    keep_scope: bool = False,
    unwrap_wrappers: bool = False,
) -> str:
    """Extract the base type name from a Rust type node.

    Strips refs/dyn and, optionally, wrappers.
    """
    if node is None:
        return ""
    if node.type in ("reference_type", "pointer_type"):
        inner = node.child_by_field_name("type")
        return _rust_unwrap_type(
            inner, source, keep_scope=keep_scope, unwrap_wrappers=unwrap_wrappers
        )
    if node.type == "generic_type":
        inner = node.child_by_field_name("type")
        if unwrap_wrappers:
            outer_name = _rust_unwrap_type(inner, source, keep_scope=False)
            if outer_name in _RUST_TRANSPARENT_WRAPPERS:
                type_args = node.child_by_field_name("type_arguments") or next(
                    (c for c in node.named_children if c.type == "type_arguments"), None
                )
                if type_args is not None:
                    first_arg = next(
                        (c for c in type_args.named_children if c.type != "lifetime"), None
                    )
                    if first_arg is not None:
                        return _rust_unwrap_type(
                            first_arg,
                            source,
                            keep_scope=keep_scope,
                            unwrap_wrappers=unwrap_wrappers,
                        )
        return _rust_unwrap_type(
            inner, source, keep_scope=keep_scope, unwrap_wrappers=unwrap_wrappers
        )
    if node.type == "dynamic_type":
        trait_node = node.child_by_field_name("trait") or next(
            (c for c in node.named_children if c.type != "lifetime"), None
        )
        return _rust_unwrap_type(
            trait_node, source, keep_scope=keep_scope, unwrap_wrappers=unwrap_wrappers
        )
    if node.type == "bounded_type":
        primary = next((c for c in node.named_children if c.type != "lifetime"), None)
        return _rust_unwrap_type(
            primary, source, keep_scope=keep_scope, unwrap_wrappers=unwrap_wrappers
        )
    if node.type == "parenthesized_type":
        inner = next(iter(node.named_children), None)
        return _rust_unwrap_type(
            inner, source, keep_scope=keep_scope, unwrap_wrappers=unwrap_wrappers
        )
    if node.type == "scoped_type_identifier":
        if keep_scope:
            return _strip_generics(_compact(_text(node, source))).replace("::", ".").lstrip(".")
        name = node.child_by_field_name("name")
        return _text(name, source) if name is not None else _text(node, source).rsplit("::", 1)[-1]
    return _strip_generics(_compact(_text(node, source))).lstrip("&*")


def _rust_rewrite_path(
    text: str,
    base_mod: str,
    crate_name: str = "",
    workspace_crates: Mapping[str, str] | None = None,
) -> str | None:
    """Rewrite leading ``crate.``, ``super.``, ``self.`` or workspace crate segments."""
    segs = text.split(".")
    head = segs[0]
    rest = segs[1:]
    if head == "crate" and rest:
        crate_root = crate_name or (base_mod.split(".", 1)[0] if base_mod else "crate")
        return ".".join([crate_root, *rest])
    if head == "super":
        n_super = 0
        while n_super < len(segs) and segs[n_super] == "super":
            n_super += 1
        rem = segs[n_super:]
        mod_parts = base_mod.split(".") if base_mod else []
        min_len = 1 if crate_name and mod_parts and mod_parts[0] == crate_name else 0
        popped = min(n_super, max(0, len(mod_parts) - min_len))
        parent_mod = ".".join(mod_parts[: len(mod_parts) - popped])
        return ".".join([parent_mod, *rem] if parent_mod else rem) or None
    if head == "self" and rest:
        return ".".join([base_mod, *rest] if base_mod else rest)
    if workspace_crates and head in workspace_crates and rest:
        return ".".join([workspace_crates[head], *rest])
    return None


def _rust_use_paths(node: Node, source: bytes, prefix: str = "") -> list[tuple[str, str | None]]:
    """Flatten a Rust ``use`` tree into ``(full_path, alias)`` pairs."""
    ntype = node.type
    if ntype == "self" and prefix:
        return [(prefix, None)]
    if ntype in ("identifier", "crate", "self", "super", "metavariable", "scoped_identifier"):
        seg = _text(node, source).lstrip(":")
        return [(f"{prefix}::{seg}" if prefix else seg, None)] if seg else []
    if ntype == "use_as_clause":
        path_node = node.child_by_field_name("path")
        alias = _text(node.child_by_field_name("alias"), source) or None
        return (
            [(p, alias) for p, _ in _rust_use_paths(path_node, source, prefix)] if path_node else []
        )
    if ntype in ("scoped_use_list", "use_list"):
        sub = (
            _text(node.child_by_field_name("path"), source).lstrip(":")
            if ntype == "scoped_use_list"
            else ""
        )
        new_prefix = f"{prefix}::{sub}" if prefix and sub else (sub or prefix)
        list_node = node.child_by_field_name("list") if ntype == "scoped_use_list" else node
        if list_node is None:
            return []
        return [p for c in list_node.named_children for p in _rust_use_paths(c, source, new_prefix)]
    if ntype == "use_wildcard":
        pnode = next((c for c in node.named_children if c.type != "*"), None)
        seg = _text(pnode, source).lstrip(":") if pnode is not None else ""
        full = "::".join(p for p in (prefix, seg, "*") if p)
        return [(full, None)]
    return []


class _Extractor:
    def __init__(
        self,
        language: str,
        rel_path: str,
        source: bytes,
        module_name: str,
        imports: dict[str, str] | None,
        known_fqnames: set[str] | frozenset[str] | None,
        known_names: dict[str, str] | None,
        internal_specifiers: frozenset[str] = frozenset(),
        crate_name: str | None = None,
        workspace_crates: Mapping[str, str] | None = None,
        field_types: Mapping[tuple[str, str], str] | None = None,
        parent_by_id: Mapping[int, Node | None] | None = None,
        nearest_scope_by_id: Mapping[int, Node | None] | None = None,
    ) -> None:
        self.language = language
        self.rel_path = rel_path
        self.source = source
        self.module = module_name
        self.known = known_fqnames
        self.names = known_names or {}
        self.columns = LineColumns(source)
        self.imports: dict[str, str] = {}
        self.import_specs: list[tuple[Node, str, str | None]] = []
        self._aliases: dict[int, list[tuple[str, int, str]]] = {}
        self._local_vars: dict[int, frozenset[str]] = {}
        self._explicit_imports = imports or {}
        self._internal_specifiers = internal_specifiers
        self.crate_name = crate_name
        self.workspace_crates = dict(workspace_crates or {})
        self.field_types = dict(field_types or {})
        self._parent_by_id: Mapping[int, Node | None] | None = parent_by_id
        self._nearest_scope: Mapping[int, Node | None] | None = nearest_scope_by_id

    def _parent(self, node: Node) -> Node | None:
        if self._parent_by_id is not None and node.id in self._parent_by_id:
            return self._parent_by_id[node.id]
        return node.parent

    def _build_tree_maps(self, root: Node) -> None:
        """Walk ``root`` once iteratively to map node id -> nearest enclosing scope (and parent)."""
        build_parents = self._parent_by_id is None
        parent_by_id: dict[int, Node | None] = {}
        nearest_scope: dict[int, Node | None] = {}
        stack: list[tuple[Node, Node | None, Node | None]] = [(root, None, None)]
        while stack:
            node, parent, scope_node = stack.pop()
            nid = node.id
            if build_parents:
                parent_by_id[nid] = parent
            nearest_scope[nid] = scope_node
            children = node.named_children
            if not children:
                continue
            if self._scope_kind(node) is not None:
                child_scope: Node | None = node
            else:
                child_scope = scope_node
            for child in children:
                stack.append((child, node, child_scope))
        if build_parents:
            self._parent_by_id = parent_by_id
        self._nearest_scope = nearest_scope

    # ----------------------------------------------------------------- imports
    def _nested_import_nodes(
        self, container: Node, import_type: str, wrapper_type: str
    ) -> list[Node]:
        out: list[Node] = []
        for child in container.children:
            if child.type == import_type:
                out.append(child)
            elif child.type == wrapper_type and (body := child.child_by_field_name("body")):
                out.extend(self._nested_import_nodes(body, import_type, wrapper_type))
        return out

    def collect_imports(self, root: Node) -> None:
        """Every absolute import binding (external ones included) of the file."""
        imports: dict[str, str] = {}
        specs: list[tuple[Node, str, str | None]] = []
        if self.language == "rust":
            nodes = self._nested_import_nodes(root, "use_declaration", "mod_item")
        elif self.language == "csharp":
            nodes = self._nested_import_nodes(root, "using_directive", "namespace_declaration")
        else:
            nodes = root.children
        for node in nodes:
            if self.language == "python":
                self._python_import(node, imports, specs)
            elif self.language == "java" and node.type == "import_declaration":
                text = _text(node, self.source).strip()
                match = re.match(r"import\s+(?:static\s+)?([\w.*]+)\s*;", text)
                if match:
                    raw = match.group(1)
                    if not text.startswith("import static"):
                        imports[raw.rsplit(".", 1)[-1]] = raw
                    specs.append((node, raw, None))
            elif self.language == "typescript" and node.type == "import_statement":
                self._ts_import(node, imports, specs)
            elif self.language == "go" and node.type == "import_declaration":
                self._go_import(node, imports, specs)
            elif self.language == "rust" and node.type == "use_declaration":
                self._rust_import(node, imports, specs)
            elif self.language == "csharp" and node.type == "using_directive":
                alias_node = node.child_by_field_name("name")
                tnode = next(
                    (
                        c
                        for c in node.named_children
                        if c != alias_node
                        and c.type in ("identifier", "qualified_name", "generic_name")
                    ),
                    None,
                )
                raw = _text(tnode, self.source).strip()
                if raw:
                    alias = _text(alias_node, self.source).strip() if alias_node else None
                    key = alias or raw.rsplit(".", 1)[-1]
                    if key:
                        imports[key] = raw
                    specs.append((node, raw, alias or None))
        imports.update(self._explicit_imports)
        self.imports = imports
        self.import_specs = specs

    def _python_import(
        self, node: Node, imports: dict[str, str], specs: list[tuple[Node, str, str | None]]
    ) -> None:
        if node.type == "import_statement":
            for child in node.named_children:
                if child.type == "dotted_name":
                    dotted = _text(child, self.source)
                    imports[dotted.split(".", 1)[0]] = dotted.split(".", 1)[0]
                    specs.append((child, dotted, None))
                elif child.type == "aliased_import":
                    name = _text(child.child_by_field_name("name"), self.source)
                    alias = _text(child.child_by_field_name("alias"), self.source)
                    if name:
                        imports[alias or name.split(".", 1)[0]] = name
                        specs.append((child, name, alias or None))
        elif node.type == "import_from_statement":
            module = node.child_by_field_name("module_name")
            if module is None or module.type == "relative_import":
                return
            base = _text(module, self.source)
            specs.append((node, base, None))
            for child in node.named_children:
                if child == module:
                    continue
                if child.type == "dotted_name":
                    name = _text(child, self.source)
                    imports[name] = f"{base}.{name}"
                elif child.type == "aliased_import":
                    name = _text(child.child_by_field_name("name"), self.source)
                    alias = _text(child.child_by_field_name("alias"), self.source) or name
                    imports[alias] = f"{base}.{name}"

    def _ts_import(
        self, node: Node, imports: dict[str, str], specs: list[tuple[Node, str, str | None]]
    ) -> None:
        source_node = node.child_by_field_name("source")
        specifier = _text(source_node, self.source).strip("'\"`")
        if not specifier or specifier.startswith(".") or specifier in self._internal_specifiers:
            return
        specs.append((node, specifier, None))
        for clause in node.named_children:
            if clause.type != "import_clause":
                continue
            for part in clause.named_children:
                if part.type == "identifier":
                    imports[_text(part, self.source)] = f"{specifier}.default"
                elif part.type == "named_imports":
                    for spec in part.named_children:
                        name = _text(spec.child_by_field_name("name"), self.source)
                        alias = _text(spec.child_by_field_name("alias"), self.source) or name
                        if name:
                            imports[alias] = f"{specifier}.{name}"

    def _go_import(
        self, node: Node, imports: dict[str, str], specs: list[tuple[Node, str, str | None]]
    ) -> None:
        stack = [node]
        import_specs: list[Node] = []
        while stack:
            cur = stack.pop()
            if cur.type == "import_spec":
                import_specs.append(cur)
            else:
                stack.extend(reversed(cur.named_children))
        for spec in import_specs:
            path_node = spec.child_by_field_name("path")
            raw_path = _unquote_string(_text(path_node, self.source)) if path_node else None
            if not raw_path:
                continue
            name_node = spec.child_by_field_name("name")
            alias = _text(name_node, self.source).strip() if name_node is not None else None
            if alias not in (".", "_"):
                local_name = alias or _go_default_pkg_name(raw_path)
                if local_name:
                    imports[local_name] = raw_path
            specs.append((spec, raw_path, alias or None))

    def _rust_import(
        self, node: Node, imports: dict[str, str], specs: list[tuple[Node, str, str | None]]
    ) -> None:
        arg = node.child_by_field_name("argument")
        if arg is None:
            return
        for path, alias in _rust_use_paths(arg, self.source):
            local = alias or path.rsplit("::", 1)[-1]
            if local and local != "*":
                imports[local] = path.replace("::", ".")
            specs.append((node, path, alias))

    # -------------------------------------------------------------- resolution
    def _is_known(self, fqname: str) -> bool:
        return self.known is None or fqname in self.known

    def _rust_rewrite_path(self, text: str, mod_fq: str | None) -> str | None:
        return _rust_rewrite_path(
            text, mod_fq or self.module, self.crate_name, self.workspace_crates
        )

    def resolve_internal(
        self,
        text: str,
        class_fq: str | None,
        *,
        local_names: AbstractSet[str] = frozenset(),
        mod_fq: str | None = None,
    ) -> str | None:
        """Resolve source text to an in-repo fqname (``None`` when it is not known)."""
        text = text.replace("::", ".")
        head, _, rest = text.partition(".")
        suffix = f".{rest}" if rest else ""
        candidates: list[str] = []
        if head in _SELF_NAMES and class_fq:
            candidates.append(class_fq + suffix)
        if self.language == "rust":
            rewritten = self._rust_rewrite_path(text, mod_fq)
            if rewritten:
                candidates.append(rewritten)
        if head in self.imports:
            imp_target = self.imports[head] + suffix
            if self.language == "rust":
                imp_rewritten = self._rust_rewrite_path(imp_target, mod_fq)
                if imp_rewritten:
                    candidates.append(imp_rewritten)
            candidates.append(imp_target)
        if mod_fq:
            candidates.append(f"{mod_fq}.{text}")
        candidates.append(f"{self.module}.{text}" if self.module else text)
        if class_fq and head not in _SELF_NAMES:
            candidates.append(f"{class_fq}.{text}")
        if self.names and head not in local_names and head in self.names:
            candidates.append(self.names[head] + suffix)
        if self.known is None:
            return candidates[0] if candidates else None
        for candidate in candidates:
            if candidate in self.known:
                return candidate
        return None

    def resolve_external(self, text: str) -> str | None:
        head, _, rest = text.replace("::", ".").partition(".")
        if head in self.imports:
            return self.imports[head] + (f".{rest}" if rest else "")
        return None

    # ------------------------------------------------------------------ scopes
    def scope_of(self, node: Node) -> tuple[list[str], str | None, Node | None]:
        """Names of the enclosing classes/functions, the class fqname and function node."""
        chain: list[tuple[str, str, Node]] = []
        nearest = self._nearest_scope
        current = nearest[node.id] if nearest is not None and node.id in nearest else node.parent
        while current is not None:
            kind = self._scope_kind(current)
            if kind is not None:
                name = _text(current.child_by_field_name("name"), self.source)
                if name:
                    chain.append((kind, name, current))
                    if self.language == "go" and current.type == "method_declaration":
                        recv_type = _go_receiver_type(current, self.source)
                        if recv_type:
                            chain.append(("class", recv_type, current))
            elif self.language == "rust" and current.type == "impl_item":
                impl_type = _rust_unwrap_type(current.child_by_field_name("type"), self.source)
                if impl_type:
                    chain.append(("class", impl_type, current))
            elif self.language == "rust" and current.type == "mod_item":
                mod_name = _text(current.child_by_field_name("name"), self.source)
                if mod_name:
                    chain.append(("module", mod_name, current))
            if nearest is not None and current.id in nearest:
                current = nearest[current.id]
            else:
                current = current.parent
        chain.reverse()
        names = [name for _, name, _ in chain]
        class_fq = None
        for index in range(len(chain) - 1, -1, -1):
            if chain[index][0] == "class":
                class_names = names[: index + 1]
                class_fq = ".".join([self.module, *class_names] if self.module else class_names)
                break
        function = next((n for kind, _, n in reversed(chain) if kind == "function"), None)
        return names, class_fq, function

    def _enclosing_mod_fq(self, node: Node) -> str | None:
        if self.language != "rust":
            return None
        mods: list[str] = []
        current = node.parent
        while current is not None:
            if current.type == "mod_item":
                mod_name = _text(current.child_by_field_name("name"), self.source)
                if mod_name:
                    mods.append(mod_name)
            current = current.parent
        if not mods:
            return None
        mods.reverse()
        return ".".join([self.module, *mods] if self.module else mods)

    def _scope_kind(self, node: Node) -> str | None:
        if node.type in _CLASS_NODES[self.language]:
            return "class"
        if node.type in _FUNCTION_NODES[self.language]:
            return "function"
        if self.language == "typescript" and node.type == "variable_declarator":
            value = node.child_by_field_name("value")
            if value is not None and value.type in _FUNCTION_VALUES:
                return "function"
        return None

    def _function_params(self, func_node: Node | None) -> list[str]:
        if func_node is None:
            return []
        target = func_node
        if self.language == "typescript" and func_node.type == "variable_declarator":
            val = func_node.child_by_field_name("value")
            if val is not None:
                target = val
        params_node = target.child_by_field_name("parameters")
        if params_node is None:
            return []
        out: list[str] = []
        for child in params_node.named_children:
            if self.language == "python":
                if child.type == "identifier":
                    name = _text(child, self.source)
                    if name not in _SELF_NAMES:
                        out.append(name)
                elif child.type in (
                    "default_parameter",
                    "typed_parameter",
                    "typed_default_parameter",
                ):
                    pname = _text(child.child_by_field_name("name"), self.source)
                    if not pname and child.named_children:
                        pname = _text(child.named_children[0], self.source)
                    if pname and pname not in _SELF_NAMES:
                        out.append(pname)
            elif self.language == "typescript":
                if child.type in ("required_parameter", "optional_parameter", "rest_parameter"):
                    pat = child.child_by_field_name("pattern")
                    pname = _text(pat, self.source)
                    if pname and pat is not None and pat.type == "identifier":
                        out.append(pname)
            elif self.language in ("java", "csharp") and child.type in (
                "formal_parameter",
                "parameter",
            ):
                pname = _text(child.child_by_field_name("name"), self.source)
                if pname:
                    out.append(pname)
            elif self.language == "go" and child.type in (
                "parameter_declaration",
                "variadic_parameter_declaration",
            ):
                for sub in child.named_children:
                    if sub.type == "identifier":
                        pname = _text(sub, self.source)
                        if pname:
                            out.append(pname)
            elif self.language == "rust" and child.type == "parameter":
                out.extend(_pattern_identifiers(child.child_by_field_name("pattern"), self.source))
        return out

    def _local_scope_names(self, function: Node | None) -> frozenset[str]:
        """Return parameter and local-variable names bound inside ``function``."""
        if function is None:
            return frozenset()
        cached = self._local_vars.get(function.id)
        if cached is not None:
            return cached
        names: set[str] = set(self._function_params(function))
        stack = list(reversed(function.children))
        barrier = _FUNCTION_NODES[self.language] | _CLASS_NODES[self.language]
        if self.language == "python":
            barrier = barrier | {"lambda"}
        while stack:
            node = stack.pop()
            if node.type in barrier:
                continue
            self._collect_local_var(node, names)
            stack.extend(reversed(node.children))
        result = frozenset(names)
        self._local_vars[function.id] = result
        return result

    def _collect_local_var(self, node: Node, names: set[str]) -> None:
        if self.language == "python":
            if node.type in ("assignment", "augmented_assignment", "for_statement"):
                names.update(_pattern_identifiers(node.child_by_field_name("left"), self.source))
            elif node.type == "as_pattern_target":
                for child in node.named_children:
                    names.update(_pattern_identifiers(child, self.source))
            elif node.type == "named_expression":
                names.update(_pattern_identifiers(node.child_by_field_name("name"), self.source))
        elif self.language == "typescript":
            if node.type == "variable_declarator":
                names.update(_pattern_identifiers(node.child_by_field_name("name"), self.source))
            elif node.type == "for_in_statement":
                names.update(_pattern_identifiers(node.child_by_field_name("left"), self.source))
            elif node.type == "catch_clause":
                names.update(
                    _pattern_identifiers(node.child_by_field_name("parameter"), self.source)
                )
        elif self.language == "java":
            if node.type == "local_variable_declaration":
                for decl in node.named_children:
                    if decl.type == "variable_declarator":
                        vname = _text(decl.child_by_field_name("name"), self.source)
                        if vname:
                            names.add(vname)
            elif node.type in ("enhanced_for_statement", "catch_formal_parameter"):
                vname = _text(node.child_by_field_name("name"), self.source)
                if vname:
                    names.add(vname)
        elif self.language == "go":
            if node.type in ("short_var_declaration", "range_clause"):
                left = node.child_by_field_name("left")
                if left is not None:
                    names.update(_pattern_identifiers(left, self.source))
            elif node.type == "var_spec":
                for child in node.named_children:
                    if child.type == "identifier":
                        vname = _text(child, self.source)
                        if vname and vname != "_":
                            names.add(vname)
        elif self.language == "csharp":
            if node.type == "variable_declaration":
                for decl in node.named_children:
                    if decl.type == "variable_declarator":
                        vname = _text(decl.child_by_field_name("name"), self.source)
                        if vname:
                            names.add(vname)
            elif node.type in ("foreach_statement", "catch_declaration"):
                vname = _text(
                    node.child_by_field_name("left") or node.child_by_field_name("name"),
                    self.source,
                )
                if vname:
                    names.add(vname)
        elif self.language == "rust" and node.type in ("let_declaration", "for_expression"):
            names.update(_pattern_identifiers(node.child_by_field_name("pattern"), self.source))

    # ----------------------------------------------------------------- aliases
    def aliases(self, scope: Node | None, root: Node) -> list[tuple[str, int, str]]:
        """``x = Cls(...)`` style local bindings and Java class fields visible to ``scope``."""
        owner = scope if scope is not None else root
        cached = self._aliases.get(owner.id)
        if cached is not None:
            return cached
        found: list[tuple[str, int, str]] = []
        if self.language in ("java", "csharp") and scope is not None:
            # Class fields (and C# 12 primary-constructor params) act like aliases.
            cur = self._parent(scope)
            while cur is not None:
                if cur.type in _CLASS_NODES[self.language]:
                    if self.language == "csharp":
                        for ch in cur.children:
                            if ch.type == "parameter_list":
                                for p in ch.named_children:
                                    if p.type == "parameter":
                                        pname = _text(p.child_by_field_name("name"), self.source)
                                        ptype = _strip_generics(
                                            _text(p.child_by_field_name("type"), self.source)
                                        ).rstrip("?")
                                        if pname and ptype:
                                            found.append((pname, p.start_point[0], ptype))
                    body = cur.child_by_field_name("body")
                    if body is not None:
                        for member in body.named_children:
                            if member.type == "field_declaration":
                                self._collect_java_field_alias(member, found)
                            elif (
                                self.language == "csharp" and member.type == "property_declaration"
                            ):
                                pname = _text(member.child_by_field_name("name"), self.source)
                                ptype = _strip_generics(
                                    _text(member.child_by_field_name("type"), self.source)
                                ).rstrip("?")
                                if pname and ptype:
                                    found.append((pname, member.start_point[0], ptype))
                    break
                cur = self._parent(cur)
        stack = [
            c
            for c in reversed(owner.named_children)
            if c.named_child_count > 0
            or c.type
            in (
                "assignment",
                "expression_statement",
                "variable_declaration",
                "lexical_declaration",
                "short_var_declaration",
                "let_declaration",
            )
        ]
        barrier = _FUNCTION_NODES[self.language] | _CLASS_NODES[self.language]
        if self.language == "python":
            barrier = barrier | {"lambda"}
        while stack:
            node = stack.pop()
            if node.type in barrier:
                continue
            self._collect_alias(node, found)
            if node.named_child_count > 0 and node.type not in ("string", "comment"):
                for child in reversed(node.named_children):
                    if child.named_child_count > 0:
                        stack.append(child)
        found.sort(key=lambda item: item[1])
        self._aliases[owner.id] = found
        return found

    def _collect_java_field_alias(self, node: Node, found: list[tuple[str, int, str]]) -> None:
        vdecl = next(
            (c for c in node.named_children if c.type == "variable_declaration"),
            node,
        )
        declared = _strip_generics(_text(vdecl.child_by_field_name("type"), self.source)).rstrip(
            "?"
        )
        if not declared or declared == "var":
            return
        row = node.start_point[0]
        for declarator in vdecl.named_children:
            if declarator.type != "variable_declarator":
                continue
            name = _text(declarator.child_by_field_name("name"), self.source)
            value = declarator.child_by_field_name("value") or next(
                (c for c in declarator.named_children if c.type == "object_creation_expression"),
                None,
            )
            type_text = declared
            if value is not None and value.type == "object_creation_expression":
                type_text = _strip_generics(_text(value.child_by_field_name("type"), self.source))
            if name and type_text:
                found.append((name, row, type_text))

    def _collect_alias(self, node: Node, found: list[tuple[str, int, str]]) -> None:
        row = node.start_point[0]
        if self.language == "python" and node.type == "assignment":
            left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
            if (
                left is not None
                and left.type == "identifier"
                and right is not None
                and right.type == "call"
            ):
                callee = _compact(_text(right.child_by_field_name("function"), self.source))
                if callee:
                    found.append((_text(left, self.source), row, callee))
        elif self.language == "typescript" and node.type == "variable_declarator":
            name, value = node.child_by_field_name("name"), node.child_by_field_name("value")
            if name is not None and name.type == "identifier" and value is not None:
                if value.type == "new_expression":
                    callee = _compact(_text(value.child_by_field_name("constructor"), self.source))
                elif value.type == "call_expression":
                    callee = _compact(_text(value.child_by_field_name("function"), self.source))
                else:
                    callee = ""
                if callee:
                    found.append((_text(name, self.source), row, callee))
        elif self.language in ("java", "csharp"):
            if node.type in ("local_variable_declaration", "variable_declaration"):
                declared = _strip_generics(
                    _text(node.child_by_field_name("type"), self.source)
                ).rstrip("?")
                for declarator in node.named_children:
                    if declarator.type != "variable_declarator":
                        continue
                    name = _text(declarator.child_by_field_name("name"), self.source)
                    value = declarator.child_by_field_name("value") or next(
                        (
                            c
                            for c in declarator.named_children
                            if c.type == "object_creation_expression"
                        ),
                        None,
                    )
                    type_text = declared
                    if value is not None and value.type == "object_creation_expression":
                        type_text = _strip_generics(
                            _text(value.child_by_field_name("type"), self.source)
                        )
                    if name and type_text and type_text != "var":
                        found.append((name, row, type_text))
            elif node.type in ("formal_parameter", "parameter"):
                name = _text(node.child_by_field_name("name"), self.source)
                type_text = _strip_generics(
                    _text(node.child_by_field_name("type"), self.source)
                ).rstrip("?")
                if name and type_text:
                    found.append((name, row, type_text))
        elif self.language == "go":
            if node.type == "short_var_declaration":
                left = node.child_by_field_name("left")
                right = node.child_by_field_name("right")
                if left is not None and right is not None:
                    lhs_nodes = [c for c in left.named_children if c.type == "identifier"]
                    rhs_nodes = list(right.named_children)
                    for idx, lnode in enumerate(lhs_nodes):
                        lname = _text(lnode, self.source)
                        if not lname or lname == "_":
                            continue
                        rnode = (
                            rhs_nodes[idx]
                            if idx < len(rhs_nodes)
                            else (rhs_nodes[0] if len(rhs_nodes) == 1 else None)
                        )
                        if rnode is None:
                            continue
                        callee = self._go_rhs_type_or_callee(rnode)
                        if callee:
                            found.append((lname, row, callee))
            elif node.type == "var_spec":
                type_node = node.child_by_field_name("type")
                value_node = node.child_by_field_name("value")
                declared = _go_unwrap_type(type_node, self.source)
                rhs_list = list(value_node.named_children) if value_node is not None else []
                name_nodes = [c for c in node.named_children if c.type == "identifier"]
                for idx, nnode in enumerate(name_nodes):
                    vname = _text(nnode, self.source)
                    if not vname or vname == "_":
                        continue
                    rnode = rhs_list[idx] if idx < len(rhs_list) else None
                    callee = self._go_rhs_type_or_callee(rnode) if rnode is not None else ""
                    if callee or declared:
                        found.append((vname, row, callee or declared))
            elif node.type in ("parameter_declaration", "variadic_parameter_declaration"):
                type_node = node.child_by_field_name("type")
                type_text = _go_unwrap_type(type_node, self.source)
                if type_text:
                    for sub in node.named_children:
                        if sub.type == "identifier":
                            pname = _text(sub, self.source)
                            if pname and pname != "_":
                                found.append((pname, row, type_text))
        elif self.language == "rust":
            if node.type == "let_declaration":
                pats = _pattern_identifiers(node.child_by_field_name("pattern"), self.source)
                pat = pats[0] if len(pats) == 1 else ""
                val = node.child_by_field_name("value")
                typ = _rust_unwrap_type(
                    node.child_by_field_name("type"),
                    self.source,
                    keep_scope=True,
                    unwrap_wrappers=True,
                )
                callee = ""
                if val is not None and val.type == "call_expression":
                    fn_text = _text(val.child_by_field_name("function"), self.source).replace(
                        "::", "."
                    )
                    recv, dot, _method = fn_text.rpartition(".")
                    callee = recv if dot and recv.rsplit(".", 1)[-1][:1].isupper() else fn_text
                elif val is not None and val.type == "struct_expression":
                    callee = _rust_unwrap_type(
                        val.child_by_field_name("name"), self.source, keep_scope=True
                    )
                if pat and (typ or callee):
                    found.append((pat, row, typ or callee))
            elif node.type == "parameter":
                pats = _pattern_identifiers(node.child_by_field_name("pattern"), self.source)
                pat = pats[0] if len(pats) == 1 else ""
                typ = _rust_unwrap_type(
                    node.child_by_field_name("type"),
                    self.source,
                    keep_scope=True,
                    unwrap_wrappers=True,
                )
                if pat and typ:
                    found.append((pat, row, typ))

    def _go_rhs_type_or_callee(self, node: Node) -> str:
        if node.type == "unary_expression":
            operand = node.child_by_field_name("operand")
            if operand is not None:
                node = operand
        if node.type == "call_expression":
            return _compact(_text(node.child_by_field_name("function"), self.source))
        if node.type == "composite_literal":
            return _go_unwrap_type(node.child_by_field_name("type"), self.source)
        return ""

    # --------------------------------------------------------------- arguments
    def classify_arguments(
        self,
        args_node: Node | None,
        row: int,
        class_fq: str | None,
        aliases: list[tuple[str, int, str]],
        *,
        local_names: AbstractSet[str] = frozenset(),
        mod_fq: str | None = None,
    ) -> list[dict[str, Any]]:
        if args_node is None:
            return []
        out: list[dict[str, Any]] = []
        for child in args_node.named_children:
            if child.type in ("comment", "line_comment", "block_comment"):
                continue
            item = self._classify(
                child, row, class_fq, aliases, local_names=local_names, mod_fq=mod_fq
            )
            item["pos"] = len(out)
            out.append(item)
        return out

    def _classify(
        self,
        node: Node,
        row: int,
        class_fq: str | None,
        aliases: list[tuple[str, int, str]],
        *,
        local_names: AbstractSet[str] = frozenset(),
        mod_fq: str | None = None,
    ) -> dict[str, Any]:
        name: str | None = None
        if self.language == "csharp" and node.type in ("argument", "attribute_argument"):
            name_node = node.child_by_field_name("name")
            if name_node is not None:
                name = _text(name_node, self.source).strip()
                if node.named_children:
                    node = node.named_children[-1]
            elif (
                node.type == "attribute_argument"
                and len(node.named_children) == 1
                and node.named_children[0].type == "assignment_expression"
            ):
                assign = node.named_children[0]
                left = assign.child_by_field_name("left")
                right = assign.child_by_field_name("right")
                if left is not None and right is not None:
                    name = _text(left, self.source).strip()
                    node = right
                else:
                    node = assign
            elif (
                node.type == "attribute_argument"
                and len(node.named_children) == 2
                and node.named_children[0].type == "identifier"
            ):
                name = _text(node.named_children[0], self.source).strip()
                node = node.named_children[1]
            elif node.named_children:
                node = node.named_children[-1]
        if self.language == "python" and node.type == "keyword_argument":
            name = _text(node.child_by_field_name("name"), self.source)
            value = node.child_by_field_name("value")
            if value is not None:
                node = value
        if self.language == "typescript":
            while node.type in _TS_EXPR_WRAPPER_TYPES:
                inner = node.child_by_field_name("expression")
                if inner is None:
                    if not node.named_children:
                        break
                    inner = (
                        node.named_children[-1]
                        if node.type == "type_assertion"
                        else node.named_children[0]
                    )
                node = inner
        kind = self._arg_kind(node)
        if kind == "literal":
            # Literal values are semantic payloads (SQL, routes, topics, paths); keep their
            # original whitespace so downstream classifiers can still parse them.
            text = _text(node, self.source)[:_MAX_TEXT]
        else:
            text = _compact(_text_without_comments(node, self.source))
        item: dict[str, Any] = {"kind": kind, "text": text}
        if name:
            item["name"] = name
        if kind == "other":
            constructed = self._constructed_class(
                node, row, class_fq, aliases, local_names=local_names, mod_fq=mod_fq
            )
            if constructed:
                item.update(kind="ref", ref_fqname=constructed, ctor=True)
        if kind == "ref":
            ref, via_alias = self._resolve_ref(
                text, row, class_fq, aliases, local_names=local_names, mod_fq=mod_fq
            )
            if ref:
                item["ref_fqname"] = ref
                if via_alias:
                    item["alias"] = True
        return item

    def _constructed_class(
        self,
        node: Node,
        row: int,
        class_fq: str | None,
        aliases: list[tuple[str, int, str]],
        *,
        local_names: AbstractSet[str] = frozenset(),
        mod_fq: str | None = None,
    ) -> str | None:
        if node.type == "call":
            callee = node.child_by_field_name("function")
        elif node.type == "new_expression":
            callee = node.child_by_field_name("constructor")
        elif node.type == "object_creation_expression":
            callee = node.child_by_field_name("type")
        elif node.type == "unary_expression":
            operand = node.child_by_field_name("operand")
            if operand is not None and operand.type == "composite_literal":
                callee = operand.child_by_field_name("type")
            else:
                return None
        elif node.type == "composite_literal":
            callee = node.child_by_field_name("type")
        else:
            return None
        text = _strip_generics(_compact(_text(callee, self.source)))
        if not text:
            return None
        resolved, _alias = self._resolve_ref(
            text, row, class_fq, aliases, local_names=local_names, mod_fq=mod_fq
        )
        return resolved

    def _arg_kind(self, node: Node) -> str:
        node_type = node.type
        text = _text(node, self.source)
        if self.language == "python":
            if node_type in ("lambda",):
                return "inline_callable"
            if node_type in _PY_LITERALS:
                return "literal"
            if node_type == "identifier" or (node_type == "attribute" and "(" not in text):
                return "ref"
            return "other"
        if self.language == "typescript":
            if node_type in _FUNCTION_VALUES:
                return "inline_callable"
            if node_type == "template_string":
                return "other" if "${" in text else "literal"
            if node_type in _TS_LITERALS:
                return "literal"
            if node_type == "identifier" or (
                node_type == "member_expression" and "(" not in text and "[" not in text
            ):
                return "ref"
            return "other"
        if self.language == "go":
            if node_type == "func_literal":
                return "inline_callable"
            if node_type in _GO_LITERALS:
                return "literal"
            if node_type == "identifier" or (
                node_type == "selector_expression" and "(" not in text and "[" not in text
            ):
                return "ref"
            return "other"
        if self.language == "rust":
            if node_type == "closure_expression":
                return "inline_callable"
            if node_type in _RUST_LITERALS:
                return "literal"
            if node_type in ("identifier", "scoped_identifier") or (
                node_type == "field_expression" and "(" not in text and "[" not in text
            ):
                return "ref"
            return "other"
        if node_type == "lambda_expression":
            return "inline_callable"
        if node_type == "method_reference":
            return "ref"
        if node_type.endswith("_literal") and node_type != "class_literal":
            return "literal"
        if node_type in ("true", "false"):
            return "literal"
        if node_type == "identifier" or (
            node_type in ("field_access", "member_access_expression")
            and "(" not in text
            and "[" not in text
        ):
            return "ref"
        return "other"

    def _strip_rust_chain_wrappers(self, rest: str) -> str:
        if not rest or "." not in rest:
            return rest
        parts = rest.split(".")
        kept = [p for p in parts[:-1] if p not in _RUST_CHAIN_WRAPPERS]
        kept.append(parts[-1])
        return ".".join(kept)

    def _resolve_rust_field_chain(
        self,
        base_type: str,
        clean_rest: str,
        class_fq: str | None,
        mod_fq: str | None,
    ) -> str | None:
        if not self.field_types or "." not in clean_rest:
            return None
        field_name, _, tail_rest = clean_rest.partition(".")
        base_fq = (
            base_type
            if (self.known is None or base_type in self.known)
            else self.resolve_internal(base_type, class_fq, mod_fq=mod_fq)
        )
        if not base_fq:
            return None
        field_fq = self.field_types.get((base_fq, field_name))
        if not field_fq:
            return None
        cand = f"{field_fq}.{tail_rest}"
        if self._is_known(cand):
            return cand
        return self.resolve_internal(cand, class_fq, mod_fq=mod_fq)

    def _resolve_ref(
        self,
        text: str,
        row: int,
        class_fq: str | None,
        aliases: list[tuple[str, int, str]],
        *,
        local_names: AbstractSet[str] = frozenset(),
        mod_fq: str | None = None,
    ) -> tuple[str | None, bool]:
        head, _, rest = text.replace("::", ".").partition(".")
        clean_rest = self._strip_rust_chain_wrappers(rest) if self.language == "rust" else rest
        if head not in _SELF_NAMES:
            bound = [callee for name, r, callee in aliases if name == head and r <= row]
            if bound:
                callee = bound[-1]
                resolved = self.resolve_internal(
                    callee + (f".{clean_rest}" if clean_rest else ""), class_fq, mod_fq=mod_fq
                )
                if resolved is None and self.language == "rust" and clean_rest:
                    resolved = self._resolve_rust_field_chain(callee, clean_rest, class_fq, mod_fq)
                return resolved, resolved is not None
        elif self.language == "rust" and class_fq and clean_rest:
            cand = f"{class_fq}.{clean_rest}"
            resolved = cand if self._is_known(cand) else None
            if resolved is None:
                resolved = self._resolve_rust_field_chain(class_fq, clean_rest, class_fq, mod_fq)
            if resolved is not None:
                return resolved, False
        return self.resolve_internal(text, class_fq, local_names=local_names, mod_fq=mod_fq), False

    # ------------------------------------------------------------------- facts
    def make_row(self, kind: str, node: Node, names: list[str], **fields: Any) -> dict[str, Any]:
        row: dict[str, Any] = {
            "kind": kind,
            "file_path": self.rel_path,
            "line": node.start_point[0] + 1,
            "col": self.columns.col(node.start_point[0], node.start_point[1]),
            "end_line": node.end_point[0] + 1,
            "enclosing_fqname": ".".join([self.module, *names] if self.module else names)
            if names
            else None,
            "name_text": None,
            "name_fqname": None,
            "receiver_text": None,
            "args_json": None,
            "extra_json": None,
        }
        row.update(fields)
        return row

    def _enclosing_if_guards(self, node: Node) -> tuple[Node | None, list[Node]]:
        """Return ``(immediate_if, outer_ifs)`` when ``node`` sits inside an ``if`` condition."""
        immediate: Node | None = None
        outers: list[Node] = []
        prev: Node = node
        cur = self._parent(node)
        while cur is not None:
            if cur.type == "if_statement":
                cond = cur.child_by_field_name("condition")
                if cond is not None and (
                    prev == cond
                    or (cond.start_byte <= node.start_byte and node.end_byte <= cond.end_byte)
                ):
                    if immediate is None:
                        immediate = cur
                    else:
                        outers.append(cur)
                elif immediate is not None:
                    outers.append(cur)
            if (
                cur.type in _FUNCTION_NODES[self.language]
                or cur.type in _CLASS_NODES[self.language]
            ):
                break
            prev = cur
            cur = self._parent(cur)
        return immediate, outers

    def _find_var_if_guards(
        self, var_name: str, assign_node: Node
    ) -> tuple[Node | None, list[Node]]:
        """For ``const m = /regex/.exec(path); if (m) { ... }``, locate the ``if (m)`` guard."""
        block = self._parent(assign_node)
        while block is not None and block.type in (
            "variable_declarator",
            "lexical_declaration",
            "assignment",
            "expression_statement",
        ):
            block = self._parent(block)
        if block is None:
            return None, []
        assign_end = assign_node.end_byte
        for child in block.named_children:
            if child.start_byte < assign_end:
                continue
            if child.type == "if_statement":
                cond = child.child_by_field_name("condition")
                cond_txt = _text(cond, self.source).strip("() \t\n")
                if cond_txt == var_name or re.search(rf"\b{re.escape(var_name)}\b", cond_txt):
                    return child, []
        return None, []

    def run(self, root: Node, key: str) -> list[dict[str, Any]]:
        if self.language == "python" and self._nearest_scope is None:
            self._build_tree_maps(root)
        self.collect_imports(root)
        facts: list[dict[str, Any]] = []
        for _pattern, captures in _query(key).matches(root):
            call = _first(captures, "call")
            if call is not None:
                facts.extend(self._call_facts(call, captures, root))
                continue
            decorator = _first(captures, "decorator_node")
            if decorator is not None:
                facts.append(self._decorator_fact(decorator, captures, root))
                continue
            compare = _first(captures, "compare")
            if compare is not None:
                cfact = self._compare_fact(compare, captures)
                if cfact is not None:
                    facts.append(cfact)

        facts.extend(self._import_facts())
        facts.extend(self._literal_const_facts(root))
        facts.extend(self._inherits_facts(root))
        facts.sort(key=lambda f: (f["line"], f["col"] or 0, f["kind"], f["name_text"] or ""))
        return facts

    def _import_facts(self) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        seen: set[tuple[int, str]] = set()
        for node, raw, alias in self.import_specs:
            croot = canonical_root(raw, language="go" if self.language == "go" else None)
            if not croot:
                continue
            key = (node.start_point[0] + 1, raw)
            if key in seen:
                continue
            seen.add(key)
            out.append(
                self.make_row(
                    "import",
                    node,
                    [],
                    name_text=raw,
                    name_fqname=croot,
                    args_json=json.dumps(
                        {"canonical_root": croot, "raw": raw, "alias": alias},
                        sort_keys=True,
                    ),
                )
            )
        return out

    def _literal_const_facts(self, root: Node) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        seen: set[tuple[str, int]] = set()
        local_consts: dict[str, str] = {}

        def emit_const(
            node: Node,
            name: str,
            value: str,
            scope_names: list[str],
            extra: dict[str, Any] | None = None,
        ) -> None:
            fq = ".".join(
                [self.module, *scope_names, name] if self.module else [*scope_names, name]
            )
            key = (fq, node.start_point[0] + 1)
            if key in seen:
                return
            seen.add(key)
            if not scope_names and not extra:
                local_consts[name] = value
            payload: dict[str, Any] = {
                "value": value,
                "scope": "class" if scope_names else "module",
            }
            if extra:
                payload.update(extra)
            out.append(
                self.make_row(
                    "literal_const",
                    node,
                    scope_names,
                    name_text=name,
                    name_fqname=fq,
                    args_json=json.dumps(payload, sort_keys=True),
                )
            )

        def _const_rhs_value(node: Node | None) -> str | None:
            val = _string_literal_value(node, self.source, self.language)
            if val is not None or node is None:
                return val
            raw: str | None = None
            if self.language == "python":
                if node.type == "string":
                    cand = _text(node, self.source)
                    if cand.lstrip().lower().startswith("f"):
                        raw = cand
                elif node.type == "concatenated_string":
                    if node.named_children:
                        raw = " + ".join(_text(c, self.source) for c in node.named_children)
                elif (
                    node.type == "binary_operator"
                    and _text(node.child_by_field_name("operator"), self.source) == "+"
                ):
                    raw = _text(node, self.source)
            elif self.language == "typescript" and (
                node.type == "template_string"
                or (
                    node.type == "binary_expression"
                    and _text(node.child_by_field_name("operator"), self.source) == "+"
                )
            ):
                raw = _text(node, self.source)
            if raw is None:
                return None
            resolved = resolve_url_expr(raw, local_consts, allow_unresolved=False)
            if resolved is not None:
                return resolved
            if resolve_url_expr(raw, local_consts) is not None:
                return raw
            return None

        def scan_container(container: Node, class_names: list[str]) -> None:
            for child in container.named_children:
                if self.language == "python":
                    stmt = child
                    if stmt.type == "expression_statement" and stmt.named_children:
                        stmt = stmt.named_children[0]
                    if stmt.type == "assignment":
                        left = stmt.child_by_field_name("left")
                        right = stmt.child_by_field_name("right")
                        if left is not None and left.type == "identifier":
                            val = _const_rhs_value(right)
                            if val is not None:
                                emit_const(stmt, _text(left, self.source), val, class_names)
                    elif stmt.type == "class_definition" and not class_names:
                        cname = _text(stmt.child_by_field_name("name"), self.source)
                        body = stmt.child_by_field_name("body")
                        if cname and body is not None:
                            scan_container(body, [cname])
                elif self.language == "typescript":
                    stmt = child
                    if stmt.type == "export_statement" and stmt.named_children:
                        stmt = stmt.named_children[0]
                    if stmt.type in ("lexical_declaration", "variable_declaration"):
                        for decl in stmt.named_children:
                            if decl.type != "variable_declarator":
                                continue
                            vname = decl.child_by_field_name("name")
                            val_node = decl.child_by_field_name("value")
                            if (
                                vname is not None
                                and vname.type == "identifier"
                                and val_node is not None
                            ):
                                val = _const_rhs_value(val_node)
                                if val is not None:
                                    emit_const(decl, _text(vname, self.source), val, class_names)
                                elif val_node.type == "arrow_function":
                                    prefix_info = self._extract_ts_prefix_fn(val_node, local_consts)
                                    if prefix_info is not None:
                                        prefix, suffix = prefix_info
                                        extra: dict[str, Any] = {"prefix_fn": True}
                                        if suffix:
                                            extra["suffix"] = suffix
                                        emit_const(
                                            decl,
                                            _text(vname, self.source),
                                            prefix,
                                            class_names,
                                            extra=extra,
                                        )
                    elif (
                        stmt.type in ("class_declaration", "abstract_class_declaration")
                        and not class_names
                    ):
                        cname = _text(stmt.child_by_field_name("name"), self.source)
                        body = stmt.child_by_field_name("body")
                        if cname and body is not None:
                            for member in body.named_children:
                                if member.type == "public_field_definition":
                                    mname = _text(member.child_by_field_name("name"), self.source)
                                    val = _string_literal_value(
                                        member.child_by_field_name("value"),
                                        self.source,
                                        self.language,
                                    )
                                    if mname and val is not None:
                                        emit_const(member, mname, val, [cname])
                elif self.language == "java":
                    if child.type in _CLASS_NODES["java"]:
                        cname = _text(child.child_by_field_name("name"), self.source)
                        body = child.child_by_field_name("body")
                        if cname and body is not None:
                            scan_container(body, [*class_names, cname])
                    elif child.type == "field_declaration" and class_names:
                        for decl in child.named_children:
                            if decl.type != "variable_declarator":
                                continue
                            fname = _text(decl.child_by_field_name("name"), self.source)
                            val = _string_literal_value(
                                decl.child_by_field_name("value"), self.source, self.language
                            )
                            if fname and val is not None:
                                emit_const(decl, fname, val, class_names)
                elif self.language == "go" and child.type in (
                    "const_declaration",
                    "var_declaration",
                ):
                    for spec in child.named_children:
                        if spec.type not in ("const_spec", "var_spec"):
                            continue
                        val_list = spec.child_by_field_name("value")
                        if val_list is None:
                            continue
                        name_nodes = [c for c in spec.named_children if c.type == "identifier"]
                        val_nodes = list(val_list.named_children)
                        for idx, nnode in enumerate(name_nodes):
                            if idx >= len(val_nodes):
                                break
                            val = _string_literal_value(val_nodes[idx], self.source, "go")
                            if val is not None:
                                emit_const(spec, _text(nnode, self.source), val, class_names)
                elif self.language == "rust" and child.type in ("const_item", "static_item"):
                    cname = _text(child.child_by_field_name("name"), self.source)
                    val = _string_literal_value(
                        child.child_by_field_name("value"), self.source, "rust"
                    )
                    if cname and val is not None:
                        emit_const(child, cname, val, class_names)

        scan_container(root, [])
        return out

    def _extract_ts_prefix_fn(
        self, arrow_node: Node, local_consts: dict[str, str] | None = None
    ) -> tuple[str, str] | None:
        """Detect simple URL prefix helpers like ``(p = '') => `/api/v1/lsqm${p}` ``."""
        body = arrow_node.child_by_field_name("body")
        if body is not None and body.type == "statement_block":
            rets = [c for c in body.named_children if c.type == "return_statement"]
            body = rets[0].named_children[0] if len(rets) == 1 and rets[0].named_children else None
        if body is None or body.type != "template_string":
            return None
        param_name: str | None = None
        params_node = arrow_node.child_by_field_name("parameters")
        if params_node is not None and len(params_node.named_children) == 1:
            p0 = params_node.named_children[0]
            pname_node = p0.child_by_field_name("pattern") or p0.child_by_field_name("name") or p0
            param_name = _text(pname_node, self.source)
        elif arrow_node.child_by_field_name("parameter") is not None:
            param_name = _text(arrow_node.child_by_field_name("parameter"), self.source)
        if not param_name:
            return None
        raw = _text(body, self.source)
        if local_consts and raw.startswith("`") and raw.endswith("`"):
            # Substitute any known local_consts while preserving ${param_name}.
            for cname, cval in local_consts.items():
                if cname != param_name:
                    raw = raw.replace(f"${{{cname}}}", cval)
        match = re.match(rf"^`(/[^`$]*)\$\{{{re.escape(param_name)}\}}([^`$]*)`$", raw)
        if not match:
            return None
        return match.group(1), match.group(2)

    def _inherits_facts(self, root: Node) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        stack = [root]
        while stack:
            node = stack.pop()
            stack.extend(reversed(node.children))
            is_rust_impl = node.type == "impl_item" and self.language == "rust"
            if not is_rust_impl and node.type not in _CLASS_NODES[self.language]:
                continue
            if is_rust_impl:
                tname = _rust_unwrap_type(
                    node.child_by_field_name("trait"), self.source, keep_scope=True
                )
                cname = _rust_unwrap_type(node.child_by_field_name("type"), self.source)
                if not (tname and cname):
                    continue
                names, class_fq, _ = self.scope_of(node)
                child_fq = ".".join(
                    [self.module, *names, cname] if self.module else [*names, cname]
                )
                bases: list[tuple[str, str]] = [("implements", tname)]
            else:
                cname = _text(node.child_by_field_name("name"), self.source)
                if not cname:
                    continue
                names, class_fq, _ = self.scope_of(node)
                child_fq = ".".join(
                    [self.module, *names, cname] if self.module else [*names, cname]
                )
                bases = []
            if self.language == "python":
                supers = node.child_by_field_name("superclasses")
                if supers is not None:
                    for child in supers.named_children:
                        btxt = _strip_generics(_compact(_text(child, self.source)))
                        if btxt and btxt != "object":
                            bases.append(("extends", btxt))
            elif self.language == "typescript":
                for child in node.named_children:
                    if child.type == "class_heritage":
                        for clause in child.named_children:
                            rel = "implements" if clause.type == "implements_clause" else "extends"
                            for item in clause.named_children:
                                btxt = _strip_generics(_compact(_text(item, self.source)))
                                if btxt:
                                    bases.append((rel, btxt))
                    elif child.type == "extends_type_clause":
                        for item in child.named_children:
                            btxt = _strip_generics(_compact(_text(item, self.source)))
                            if btxt:
                                bases.append(("extends", btxt))
            elif self.language == "java":
                sc = node.child_by_field_name("superclass")
                if sc is not None:
                    for item in sc.named_children:
                        btxt = _strip_generics(_compact(_text(item, self.source)))
                        if btxt:
                            bases.append(("extends", btxt))
                for field_name in ("interfaces",):
                    iface_node = node.child_by_field_name(field_name)
                    if iface_node is not None:
                        for sub in iface_node.named_children:
                            items = sub.named_children if sub.type == "type_list" else [sub]
                            for item in items:
                                btxt = _strip_generics(_compact(_text(item, self.source)))
                                if btxt:
                                    bases.append(("implements", btxt))
                if node.type == "interface_declaration":
                    for child in node.named_children:
                        if child.type == "extends_interfaces":
                            for sub in child.named_children:
                                items = sub.named_children if sub.type == "type_list" else [sub]
                                for item in items:
                                    btxt = _strip_generics(_compact(_text(item, self.source)))
                                    if btxt:
                                        bases.append(("extends", btxt))
            elif self.language == "go":
                type_node = node.child_by_field_name("type")
                if type_node is not None and type_node.type == "struct_type":
                    flist = next(
                        (c for c in type_node.named_children if c.type == "field_declaration_list"),
                        None,
                    )
                    if flist is not None:
                        for fdecl in flist.named_children:
                            if fdecl.type != "field_declaration":
                                continue
                            if any(c.type == "field_identifier" for c in fdecl.named_children):
                                continue
                            ft_node = fdecl.child_by_field_name("type")
                            btxt = _go_unwrap_type(ft_node, self.source)
                            if btxt:
                                bases.append(("extends", btxt))
                elif type_node is not None and type_node.type == "interface_type":
                    for sub in type_node.named_children:
                        if sub.type == "type_elem":
                            btxt = _go_unwrap_type(sub, self.source)
                            if btxt:
                                bases.append(("extends", btxt))

            mod_fq = self._enclosing_mod_fq(node)
            for rel_kind, btxt in bases:
                resolved = (
                    self.resolve_internal(btxt, class_fq, mod_fq=mod_fq)
                    or self.resolve_external(btxt)
                    or btxt
                )
                out.append(
                    self.make_row(
                        "inherits",
                        node,
                        [*names, cname],
                        enclosing_fqname=child_fq,
                        name_text=btxt,
                        name_fqname=resolved,
                        receiver_text=rel_kind,
                        args_json=json.dumps(
                            {
                                "child_fqname": child_fq,
                                "base_name": btxt,
                                "base_fqname": resolved,
                                "relation": rel_kind,
                            },
                            sort_keys=True,
                        ),
                        extra_json=json.dumps({"tier": "tree-sitter"}, sort_keys=True),
                    )
                )
        return out

    def _compare_fact(self, node: Node, captures: dict[str, list[Node]]) -> dict[str, Any] | None:
        lhs_node = _first(captures, "lhs")
        lit_node = _first(captures, "literal")
        op_node = _first(captures, "op")
        if lhs_node is None or lit_node is None:
            return None

        op_kind: str | None = None
        if self.language == "python" and node.type == "comparison_operator":
            op_raw = (
                self.source[lhs_node.end_byte : lit_node.start_byte]
                .decode("utf-8", errors="replace")
                .strip()
            )
            if op_raw not in _EQ_OPERATORS:
                return None
            op_kind = "eq"
        elif op_node is not None:
            op_txt = _text(op_node, self.source).strip()
            op_kind = "eq" if op_txt in _EQ_OPERATORS else _COMPARE_METHOD_OPS.get(op_txt)
        if op_kind is None:
            return None

        # Symmetric literal/lhs normalization so `"/x".equals(path)` == `path === "/x"`.
        lhs_str = _string_literal_value(lhs_node, self.source, self.language)
        lit_str = _string_literal_value(lit_node, self.source, self.language)
        lhs_regex = _regex_literal_value(lhs_node, self.source)
        lit_regex = _regex_literal_value(lit_node, self.source)

        literal_val: str | None = None
        var_node: Node | None = None
        if lit_str is not None and lhs_str is None:
            literal_val = lit_str
            var_node = lhs_node
        elif lhs_str is not None and lit_str is None:
            literal_val = lhs_str
            var_node = lit_node
        elif op_kind == "regex":
            if lit_regex is not None:
                literal_val = lit_regex
                var_node = lhs_node
            elif lhs_regex is not None:
                literal_val = lhs_regex
                var_node = lit_node
        if literal_val is None or var_node is None:
            return None

        lhs_text = _compact(_text(var_node, self.source))
        names, _, _ = self.scope_of(node)

        imm_if, outer_ifs = self._enclosing_if_guards(node)
        node_parent = self._parent(node)
        if (
            imm_if is None
            and op_kind == "regex"
            and node_parent is not None
            and node_parent.type in ("variable_declarator", "assignment")
        ):
            vnode = node_parent.child_by_field_name("name") or node_parent.child_by_field_name(
                "left"
            )
            vname = _text(vnode, self.source).strip()
            if vname:
                imm_if, outer_ifs = self._find_var_if_guards(vname, node_parent)

        payload: dict[str, Any] = {
            "lhs": lhs_text,
            "op_kind": op_kind,
            "literal": literal_val,
        }
        if imm_if is not None:
            payload["cond_id"] = _cond_id_for(imm_if, self.rel_path)
            payload["guard_start_line"] = imm_if.start_point[0] + 1
            payload["guard_end_line"] = imm_if.end_point[0] + 1
            payload["guard_col"] = self.columns.col(imm_if.start_point[0], imm_if.start_point[1])
            if outer_ifs:
                payload["parent_cond_ids"] = [
                    _cond_id_for(outer_if, self.rel_path) for outer_if in outer_ifs
                ]

        return self.make_row(
            "compare",
            node,
            names,
            name_text=lhs_text,
            receiver_text=op_kind,
            args_json=json.dumps(payload, sort_keys=True),
        )

    def _callee_parts(self, call: Node, callee: Node) -> tuple[str, str | None, bool]:
        """(callee text, receiver text, is constructor call)."""
        if self.language == "csharp":
            if call.type == "object_creation_expression":
                return _strip_generics(_compact(_text(callee, self.source))), None, True
            if callee.type == "generic_name":
                return _strip_generics(_compact(_text(callee, self.source))), None, False
            if callee.type == "member_access_expression":
                receiver_node = callee.child_by_field_name("expression")
                name = _strip_generics(_text(callee.child_by_field_name("name"), self.source))
                if receiver_node is None:
                    return name, None, False
                receiver = _compact(_text(receiver_node, self.source))
                return (f"{receiver}.{name}" if "(" not in receiver else name), receiver, False
            if callee.type == "conditional_access_expression":
                receiver_node = callee.child_by_field_name("condition")
                binding = next(
                    (c for c in callee.named_children if c.type == "member_binding_expression"),
                    None,
                )
                name = (
                    _strip_generics(_text(binding.child_by_field_name("name"), self.source))
                    if binding
                    else ""
                )
                if receiver_node is None:
                    return name, None, False
                receiver = _compact(_text(receiver_node, self.source))
                return (f"{receiver}.{name}" if "(" not in receiver else name), receiver, False
        if self.language == "java":
            if call.type == "object_creation_expression":
                return _strip_generics(_compact(_text(callee, self.source))), None, True
            receiver_node = call.child_by_field_name("object")
            name = _text(callee, self.source)
            if receiver_node is None:
                return name, None, False
            receiver = _compact(_text(receiver_node, self.source))
            return (f"{receiver}.{name}" if "(" not in receiver else name), receiver, False
        if callee.type == "await_expression" and callee.named_children:
            # tree-sitter-typescript parses await f<T>(x) as call(await(f)); unwrap it.
            callee = callee.named_children[-1]
        text = _compact(_text(callee, self.source))
        is_new = call.type == "new_expression"
        receiver: str | None = None
        if "." in text:
            receiver = text.rsplit(".", 1)[0]
        return text, receiver, is_new

    def _extract_http_method_hint(self, args_node: Node | None, callee_text: str) -> str | None:
        tail = callee_text.rsplit(".", 1)[-1].lower()
        if tail in ("get", "post", "put", "delete", "patch", "head", "options"):
            return tail.upper()
        if args_node is None:
            return None
        for child in args_node.named_children:
            txt = _text(child, self.source)
            m = re.search(r"""(?i)\bmethod\s*[:=]\s*['"]([A-Za-z]+)['"]""", txt)
            if m:
                return m.group(1).upper()
        return None

    def _call_facts(
        self, call: Node, captures: dict[str, list[Node]], root: Node
    ) -> list[dict[str, Any]]:
        callee_node = _first(captures, "callee")
        if callee_node is None:
            return []
        names, class_fq, function = self.scope_of(call)
        mod_fq = self._enclosing_mod_fq(call)
        aliases = self.aliases(function, root)
        local_names = self._local_scope_names(function)
        row = call.start_point[0]
        callee_text, receiver, is_new = self._callee_parts(call, callee_node)
        args_node = _first(captures, "args")
        args = self.classify_arguments(
            args_node, row, class_fq, aliases, local_names=local_names, mod_fq=mod_fq
        )
        name_fqname, _alias = self._resolve_ref(
            callee_text, row, class_fq, aliases, local_names=local_names, mod_fq=mod_fq
        )
        if name_fqname is None:
            name_fqname = self.resolve_external(callee_text)
        if name_fqname is None and receiver:
            head, _, rest = callee_text.partition(".")
            bound = [c for n, r, c in aliases if n == head and r <= row]
            if bound and (external := self.resolve_external(bound[-1])):
                name_fqname = f"{external}.{rest}" if rest else external
        tok = callee_token_node(callee_node)
        extra: dict[str, Any] = {
            "callee_line": tok.start_point[0] + 1,
            "callee_col": self.columns.col(tok.start_point[0], tok.start_point[1]),
        }
        if is_new:
            extra["new"] = True
        enclosing_params = self._function_params(function)
        if enclosing_params:
            extra["enclosing_params"] = enclosing_params
        http_method = self._extract_http_method_hint(args_node, callee_text)
        if http_method:
            extra["http_method"] = http_method
        fields: dict[str, Any] = {
            "name_text": callee_text,
            "name_fqname": name_fqname,
            "receiver_text": receiver,
            "args_json": json.dumps(args, sort_keys=True),
            "extra_json": json.dumps(extra, sort_keys=True) if extra else None,
        }
        rows = [self.make_row("call", call, names, **fields)]
        if any(
            arg["kind"] == "inline_callable" or (arg["kind"] == "ref" and arg.get("ref_fqname"))
            for arg in args
        ):
            rows.append(self.make_row("register", call, names, **fields))
        return rows

    def _decorator_fact(
        self, node: Node, captures: dict[str, list[Node]], root: Node
    ) -> dict[str, Any]:
        target = _first(captures, "target") or self._parent(node)
        while target is not None and target.type in ("modifiers", "attribute_list"):
            target = self._parent(target)
        target_node = target if target is not None else node
        names, class_fq, function = self.scope_of(target_node)
        mod_fq = self._enclosing_mod_fq(target_node)
        row = node.start_point[0]
        inner = _first(captures, "decorator")
        args_node: Node | None = None
        name_node = inner
        if self.language in ("python", "typescript") and inner is not None:
            if inner.type in ("call", "call_expression"):
                name_node = inner.child_by_field_name("function")
                args_node = inner.child_by_field_name("arguments")
        elif self.language == "java":
            args_node = node.child_by_field_name("arguments")
        elif self.language == "csharp":
            args_node = node.child_by_field_name("arguments") or next(
                (c for c in node.children if c.type == "attribute_argument_list"), None
            )
        aliases = self.aliases(function, root)
        local_names = self._local_scope_names(function)
        args = self.classify_arguments(
            args_node, row, class_fq, aliases, local_names=local_names, mod_fq=mod_fq
        )
        text = _compact(_text(name_node, self.source))
        resolved, _ = self._resolve_ref(
            text, row, class_fq, aliases, local_names=local_names, mod_fq=mod_fq
        )
        target_name = _text(target.child_by_field_name("name"), self.source) if target else ""
        target_line = (target or node).start_point[0] + 1
        return self.make_row(
            "decorator",
            node,
            names,
            name_text=text,
            name_fqname=resolved or self.resolve_external(text),
            args_json=json.dumps(args, sort_keys=True),
            extra_json=json.dumps(
                {"target_line": target_line, "target_name": target_name or None},
                sort_keys=True,
            ),
        )


def _pattern_identifiers(node: Node | None, source: bytes) -> list[str]:
    if node is None:
        return []
    if node.type == "identifier":
        name = _text(node, source)
        return [name] if name and name != "_" else []
    if node.type == "tuple_struct_pattern":
        type_node = node.child_by_field_name("type")
        out: list[str] = []
        for child in node.named_children:
            if child == type_node:
                continue
            out.extend(_pattern_identifiers(child, source))
        return out
    if node.type in (
        "pattern_list",
        "tuple_pattern",
        "list_pattern",
        "expression_list",
        "mut_pattern",
    ):
        out: list[str] = []
        for child in node.named_children:
            out.extend(_pattern_identifiers(child, source))
        return out
    return []


def _cond_id_for(if_node: Node, rel_path: str) -> str:
    cond_node = if_node.child_by_field_name("condition") or if_node
    return f"{rel_path}:{cond_node.start_point[0] + 1}:{cond_node.start_point[1]}"


def _first(captures: dict[str, list[Node]], name: str) -> Node | None:
    nodes = captures.get(name)
    return nodes[0] if nodes else None


def extract_facts(
    language: str,
    rel_path: str,
    source_bytes: bytes,
    tree: Any,
    module_name: str,
    *,
    imports: dict[str, str] | None = None,
    known_fqnames: Iterable[str] | None = None,
    known_names: dict[str, str] | None = None,
    internal_specifiers: Iterable[str] | None = None,
    crate_name: str | None = None,
    workspace_crates: Mapping[str, str] | None = None,
    field_types: Mapping[tuple[str, str], str] | None = None,
    parent_by_id: Mapping[int, Node | None] | None = None,
    nearest_scope_by_id: Mapping[int, Node | None] | None = None,
) -> list[dict[str, Any]]:
    """Extract ``call``, ``decorator``, ``register``, ``compare``, ``import``, ``literal_const``,
    and ``inherits`` fact rows.

    ``tree`` is a tree-sitter ``Tree`` (or its root node). ``imports`` maps local names to
    resolved in-repo fqnames and ``known_fqnames``/``known_names`` bound resolution to the
    repository's symbols; without ``known_fqnames`` a reference falls back to the
    module-local guess ``<module>.<name>``.
    """
    key = _grammar_key(language, rel_path)
    if key is None:
        return []
    root = getattr(tree, "root_node", tree)
    known = (
        known_fqnames
        if known_fqnames is None or isinstance(known_fqnames, (set, frozenset))
        else frozenset(known_fqnames)
    )
    extractor = _Extractor(
        language,
        rel_path,
        source_bytes,
        module_name,
        imports,
        known,
        known_names,
        internal_specifiers=frozenset(internal_specifiers or ()),
        crate_name=crate_name,
        workspace_crates=workspace_crates,
        field_types=field_types,
        parent_by_id=parent_by_id,
        nearest_scope_by_id=nearest_scope_by_id,
    )
    return extractor.run(root, key)
