type: fixed

Skip Python lowercase URL string predicates (`startswith`, `endswith`, `removeprefix`, `removesuffix`) and `in`/`==`/`!=` comparison contexts when binding `ext:host:*` URL literals in `arch_indexer.graph`, preventing non-outbound URL checks from creating false-positive external host sinks.
