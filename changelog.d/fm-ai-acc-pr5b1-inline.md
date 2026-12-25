type: added

Express routes whose login guards are passed inline before the handler, including `express-jwt`, `express-basic-auth` and `passport.authenticate` guards, are now reported as `protected` when the guard refuses anonymous callers. Existing indexes need one `index --force-full` run to pick up the new results.
