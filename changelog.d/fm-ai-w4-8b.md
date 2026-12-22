type: added

Data stores are now attributed through more in-repo wrappers: Go structs that embed a store type, classes that extend or implement one, MyBatis `@Mapper` interfaces, Spring `@Cacheable`/`@CachePut`/`@CacheEvict` methods, and calls through exported client singletons such as `prisma.user.findUnique` or an imported `redis` client. Generic SQL/ORM usage (for example GORM, JPA, SQLAlchemy or Prisma) is also attributed to every concrete SQL database configured for the same module.
