type: fixed

Spring `@RequestMapping`, `@GetMapping` and related mapping annotations whose path is a `static final String` constant, an interface constant, or a `+` concatenation of constants and literals now produce HTTP entrypoints with the resolved route, including constants declared in other files of the same Java unit.
