type: fixed

Frontend HTTP calls made through a method of a module-level class instance (`export const api = new ApiClient()`) or through a wrapper that builds its URL in a local variable are now linked to their backend routes. `check-arch --ai-audit` no longer reports frontend requests for static files served from a `public/` directory as dead routes.
