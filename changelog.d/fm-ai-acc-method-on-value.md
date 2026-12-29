type: added

TypeScript method calls on typed values, such as `db.asset.create()`, are now linked to the method their declared type names, and a call whose type is uncertain stays unlinked instead of being linked to the wrong method. Incremental runs now re-index the files that import a TypeScript file when its imports, exports or declared types change, while an edit inside a function body re-indexes only that file.
