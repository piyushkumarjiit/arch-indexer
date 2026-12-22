type: added

Go projects now get `implements` links from structs to the in-repo interfaces whose methods they provide, including methods promoted through embedded structs, and mock files are left out. Calls through embedded struct fields, on the result of an interface method call and with generic type arguments now resolve to the right in-repo method, so `reach` finds more callers from routes.
