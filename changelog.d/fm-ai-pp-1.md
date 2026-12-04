type: fixed

TypeScript generic calls wrapped in `await` (`await apiRequest<T>(...)`) now unwrap the `await_expression` during fact extraction so the callee token, receiver, and HTTP route links are recorded accurately.
