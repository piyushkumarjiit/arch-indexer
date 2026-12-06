type: added

Frontend API callers are now detected through methods of object-literal HTTP clients, such as `api.get('/api/cart')` where `const api = { get: (url) => fetch(url) }`, including methods that forward the URL to another in-repo request helper.
