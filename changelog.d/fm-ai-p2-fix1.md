type: fixed

Frontend calls through an HTTP client object imported via a TypeScript path alias (such as `import apiClient from '@/common/ApiClient'`) now link to their backend routes. URLs held in a `const` or `let` inside the calling function, including relative routes like `api/items`, are now resolved instead of being dropped.
