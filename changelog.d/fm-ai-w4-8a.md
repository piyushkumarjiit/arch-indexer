type: added

Data stores are now detected from more sources: built-in rules for GORM and Go SQLite/MySQL drivers, MyBatis, Spring AI vector stores, Spring Cache, HSQLDB, Vert.x SQL/Redis clients, file APIs, Flask-SQLAlchemy and Multer disk storage. Datastore URLs without a host (such as `sqlite:///app.db` or `jdbc:h2:mem:`), Django database engines in Python settings/config files, and concrete SQL drivers declared as runtime dependencies in package manifests also add the matching data store.
