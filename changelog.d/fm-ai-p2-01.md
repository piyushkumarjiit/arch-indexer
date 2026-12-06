type: added

Frontend API callers and outbound HTTP targets now resolve URLs built from string constants, including constants defined in the same file or imported directly from another file and composed with template literals, `+` concatenation or Python f-strings. URL prefix helpers that also append a fixed suffix (such as ``(d) => `/api/${d}/list` ``) are recognised too.
