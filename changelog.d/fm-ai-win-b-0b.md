type: internal

The benchmark scorer now validates blind keys against schema v2.1/v2.2 (v2.2 makes data stores and external sinks exhaustive), scores local OS primitives separately from external sinks, adds `fe_be_links` and `visual_flows` categories, and reports micro/macro F1 in `totals`.
