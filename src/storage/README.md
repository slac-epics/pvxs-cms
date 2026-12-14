# Certificate storage

`CertificateStorage` separates certificate records from their database. The service opens the provider that `PVXS_CMS_STORAGE` compiles in through `openCertificateStorage()` and passes the interface to certificate operations, listings, status monitoring, and existing cluster synchronization.

## Layout

- `certstorage.h`: the database-independent interface. It needs only the C++ standard library and is the only storage header that service code includes.
- `Makefile`: the fragment that checks `PVXS_CMS_STORAGE` and includes the selected provider's fragment.
- `admission.md`: certificate creation and admission.
- `sqlite/`: the SQLite provider, currently the only one. See [SQLite certificate storage](sqlite/README.md).

## Select a provider

`PVXS_CMS_STORAGE` names the provider folder compiled into `pvacms`. `configure/CONFIG_SITE` sets the default, `sqlite`. Override it in `CONFIG_SITE.local` or on the make command line, from a clean tree:

```sh
make distclean
make PVXS_CMS_STORAGE=sqlite -j10
```

Each build contains one provider. A value that doesn't name a folder under `src/storage` with a `Makefile` stops the build and lists the folders that qualify.

## Add a provider

1. Create `src/storage/<provider>/` with sources that implement `CertificateStorage` and define `openCertificateStorage()`.
2. Add a `Makefile` fragment there that adds the folder to `USR_VPATH` and defines `STORAGE_PROVIDER_SRCS` and `STORAGE_PROVIDER_SYS_LIBS`. `pvacms` compiles and links both. Use `USR_VPATH`, not `SRC_DIRS`: EPICS puts every `SRC_DIRS` folder on the compiler include path.
3. Keep database headers in the provider folder. Provider folders are not on the service include path, so service code that includes a provider header fails to compile.
4. Add tests that use the database directly to `test/Makefile` under `ifeq ($(PVXS_CMS_STORAGE),<provider>)`.

## Interface

- Records contain identifiers, ordered subject units, dates, usage, approval, and status. They contain no signing keys, network messages, database handles, or statements.
- Certificate and authentication logic choose subject admission, status transitions, allowed current states, deadlines, and publication. Storage executes those requests.
- `CreationAdmission::allowSubjectOverlap()` permits matching subjects; `rejectMatchingSubjectIn(states)` rejects matches in caller-supplied stored states. An empty list checks every state.
- `create()` evaluates admission and writes the certificate and ordered units in one transaction under the serial constraint. A normal return confirms commit.
- `CreationError` distinguishes subject rejection, serial conflict, and storage failure. Its outcome is `NotCommitted` after confirmed cleanup or failure to begin, and `Unconfirmed` when cleanup or a failed commit cannot be confirmed.
- Subject admission has no separate public check operation; query errors reject creation rather than permitting unchecked insertion.
- Status changes are conditional on the supplied current states. Empty state lists remain unconditional. Renewal and request-identifier writes retain their existing transaction boundaries.
- Missing status records have `recorded=false`; missing validity has zero dates. Missing names and request identifiers are empty strings.
- Rejected status writes throw `std::runtime_error`. Status and validity preparation failures throw `std::logic_error`; other preparation failures retain each operation's existing false, empty, or exception result.
- `list()` synchronously visits candidates in creation-date order, with serials breaking ties. Its visitor returns false to stop. The caller applies the complete filter and controls which fields clients receive.
- Callers retain the existing status-update lock and cluster lock order.
- Existing peer synchronization uses `snapshot()`, `readForSync()`, `peerStatus()`, and `writePeer()`. `writePeer()` reports successful preparation, including when execution fails; its result does not confirm a committed write.

## Creation and admission

[Creation and admission](admission.md) records caller-selected subject policy, typed creation errors, atomic writes across independent connections, independent-node limits, and existing renewal and peer discrepancies. Subjects are not globally unique, and storage imposes no subject uniqueness constraint or reservation. Schema and authentication/state policy are unchanged.

## Verify

Build with `make -j10`, then run `make -C test runtests` from this checkout. Tests that use a database directly build only with their provider; [SQLite certificate storage](sqlite/README.md) lists the SQLite ones. Existing certificate-list, cluster, authenticator, and encrypted-connection tests cover the callers.
