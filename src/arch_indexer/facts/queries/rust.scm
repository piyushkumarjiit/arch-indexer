; Tier 2 fact captures for Rust: calls, comparisons, and attributes.
(call_expression
  function: (_) @callee
  arguments: (arguments) @args) @call

(binary_expression
  left: (_) @lhs
  operator: _ @op
  right: (_) @literal) @compare

(attribute_item
  (attribute . (_) @decorator)) @decorator_node
