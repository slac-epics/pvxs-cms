# Certificate storage

`CertificateStorage` separates certificate records from their database. The service opens the SQLite provider through `openCertificateStorage()` and passes the interface to certificate operations, listings, status monitoring, and existing cluster synchronization.

## Interface

- Records contain identifiers, ordered subject units, dates, usage, approval, and status. They contain no signing keys, network messages, database handles, or statements.
- Certificate logic chooses status transitions, allowed current states, deadlines, duplicate states, and publication. Storage executes those requests.
- `create()` commits a certificate and its ordered subject units in one transaction. Duplicate checks run inside that transaction. Failure rolls back both.
- Status changes are conditional on the supplied current states. Empty state lists remain unconditional. Renewal and request-identifier writes retain their existing transaction boundaries.
- Missing status records have `recorded=false`; missing validity has zero dates. Missing names and request identifiers are empty strings.
- Rejected status writes throw `std::runtime_error`. Status and validity preparation failures throw `std::logic_error`; other preparation failures retain each operation's existing false, empty, or exception result.
- `list()` synchronously visits candidates in creation-date order, with serials breaking ties. Its visitor returns false to stop. The caller applies the complete filter and controls which fields clients receive.
- The SQLite provider serializes operations on its connection. Callers retain the existing status-update lock and cluster lock order.
- Existing peer synchronization uses `snapshot()`, `readForSync()`, `peerStatus()`, and `writePeer()`. `writePeer()` reports successful preparation, including when execution fails; its result does not confirm a committed write.

## SQLite provider

SQLite remains the only built-in provider and the default. Database paths, connection settings, schema, migrations, stored states, and existing command options are unchanged. The provider owns its connection; `borrowSqliteStorage()` leaves ownership, initialization, and coordination of external access with the caller.

Database statements, filter compilation, migrations, connection settings, and ordered-unit persistence live in this directory. Filter parsing and matching stay in shared certificate code. The generic interface in `certstorage.h` requires only the C++ standard library. Provider selection, external-module registration, change notifications, and additional database engines are separate work.

## Verify

Build with `make -j10`, then run `make -C test runtests`. `testcertstorage` covers the storage contract, rollback, migration, concurrent creation, filtering, monitor selection, and a listing provider without a database connection. Existing certificate-list, cluster, authenticator, and encrypted-connection tests cover the updated callers.
