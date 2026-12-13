type: fixed

Go route extraction now binds constructor return types in short variable declarations, resolves `call_expression` and single-call wrapper closure handlers, forwards mounted `chi.Router` prefixes through intra-package router-parameter calls, resolves trailing constant/literal segments in `path.Join`, maps `http.Method*` constants in Gin `Match`/`Handle` and `chi` `Method`/`MethodFunc`, and recognizes Gin `StaticFS` and 1-arg verb calls.
