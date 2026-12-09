; Tier 2 fact captures for Rust: calls and comparisons.
(call_expression
  function: (_) @callee
  arguments: (arguments) @args) @call

(binary_expression
  left: (_) @lhs
  operator: _ @op
  right: (_) @literal) @compare
