; Tier 2 fact captures for C#: method calls, constructor calls, attributes and comparisons.
(invocation_expression
  function: (_) @callee
  arguments: (argument_list) @args) @call

(object_creation_expression
  type: (_) @callee
  arguments: (argument_list)? @args) @call

(attribute
  name: (_) @decorator) @decorator_node

(binary_expression
  left: (_) @lhs
  operator: _ @op
  right: (_) @literal) @compare

(invocation_expression
  function: (member_access_expression expression: (_) @lhs name: (identifier) @op)
  arguments: (argument_list (argument (_) @literal) .)) @compare
