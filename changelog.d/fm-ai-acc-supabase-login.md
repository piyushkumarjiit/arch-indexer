type: fixed

Next.js route handlers that check the login with Supabase (`@supabase/ssr` `auth.getUser()`) or `iron-session` (`getIronSession` with an identity field such as `user` or `isLoggedIn`), and Hono routes that check `getAuth(c)` from `@hono/clerk-auth`, now report `protected` instead of `not_determined`. Other `iron-session` fields, such as a cart or captcha flag, never make a route `protected`.
