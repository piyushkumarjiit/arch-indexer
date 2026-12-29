type: added

`arch-indexer pr-check` now compares HTTP route login status between base and head (`ROUTE_LOST_AUTH`, `NEW_OPEN_ROUTE`, and `ROUTE_AUTH_UNPROVEN` when a login check cannot be proven on head) and reports repo-level new data stores (`NEW_DATA_STORE`) and external service calls (`NEW_EXTERNAL_CALL`).
