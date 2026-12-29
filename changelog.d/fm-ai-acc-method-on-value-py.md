type: added

Python method calls on typed values (such as `h.dep.run()`, `p = get_a(); p.run()`, `if x := get_a(): x.run()`, and Django manager chains) are now linked to the method their strict declared type names, while uncertain, narrowed, or reassigned receivers stay unlinked. Incremental runs now also re-index files that import a Python file when its `api_hash` (imports, exports, class bases, member annotations, ForeignKey fields, `__init__` parameters and `self.x`, or return types) changes, while body-only edits re-index only the changed file.
