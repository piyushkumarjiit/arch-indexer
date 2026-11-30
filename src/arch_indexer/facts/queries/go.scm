; Tier 2 fact captures for Go: calls and comparisons.
(call_expression
  function: (_) @callee
  arguments: (argument_list) @args) @call

(binary_expression
  left: (_) @lhs
  operator: _ @op
  right: (_) @literal) @compare
