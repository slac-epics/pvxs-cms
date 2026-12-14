# SQLite certificate storage

The default certificate storage provider, compiled in when `PVXS_CMS_STORAGE=sqlite`. Database paths, connection settings, schema, migrations, stored states, and existing command options are unchanged. `pvacms` links `sqlite3` only through this provider.

- `sqlitestorage.cpp` and `sqlitestorage.h`: the provider, `openCertificateStorage()`, and `borrowSqliteStorage()`.
- `sqliteschema.h`: tables, indexes, migrations, and statements.
- `certsubjectunits.cpp` and `certsubjectunits.h`: ordered organizational-unit rows and their comparison.
- `sqlitefilter.cpp` and `sqlitefilter.h`: compiles the listing filter into SQLite conditions. Filter parsing and complete matching stay in shared certificate code.
- `sqlitehardening.cpp` and `sqlitehardening.h`: connection settings.
- `sqlitestmt.h`: statement ownership.
- `Makefile`: the provider fragment, which lists these sources and `sqlite3`.

The provider owns its connection and serializes operations on it. `borrowSqliteStorage()` leaves ownership, initialization, and coordination of external access with the caller.

## Tests

These tests use SQLite directly and build only when `PVXS_CMS_STORAGE=sqlite`: `testcertstorage` with its helper `testcertstoragewriter`, `testsqlitehardening`, `testcertlist`, `testcertfilter`, `testorgunits`, `testcertrequestid`, and `testcluster`. Several also cover database-independent logic.

`testcertstorage` covers typed errors, interrupted admission, unconfirmed rollback, independent connections and separate Unix processes, failed unit writes and commits, serial conflicts, terminal states, migration, filtering, and monitor selection. Run it from `test/O.<architecture>` so it can start `testcertstoragewriter`.
