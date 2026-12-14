# Certificate creation and admission

Serials must be unique within the issuing authority's authoritative store. Different serials may have identical subjects when certificate or authentication policy allows them. Storage does not impose a universal subject-uniqueness rule or maintain subject reservations.

`CreationAdmission` names the caller's policy at the storage boundary. `CreationError` reports failed creation without assuming rollback succeeded. Schema, authentication/state policy, and renewal, import, and peer rules remain unchanged.

## Existing rules

The current database represents one signing authority. Subject matching compares `CN`, `O`, and `C` using SQLite's exact, case-sensitive text equality, plus the complete ordered organizational-unit list from `cert_subject_units`.

- Unit counts and every position must match; order and repeated values matter.
- An empty list differs from a list containing an empty string.
- The legacy `certs.OU` value is not part of this comparison.
- Key identifier, serial, certificate usage, authenticator, approval flag, validity dates, and renewal dates are not part of the subject identity.
- Existing null identity components do not compare equal to the strings supplied by creation requests; migration must not turn them into empty strings.

Certificate and authentication logic select the admission rule. The standard authenticator requests rejection when a matching existing row has stored state `VALID`, `PENDING_APPROVAL`, `PENDING_RENEWAL`, or `PENDING`. `EXPIRED` and `REVOKED` rows do not block issuance. This uses stored states, not the current time: an overdue row still blocks while its stored state remains one of those four.

The test applies regardless of the incoming row's state. An ordinary creation of an `EXPIRED` row is rejected when a matching `VALID` row exists; an existing `EXPIRED` row does not block a new `VALID` row.

Production creation passes those four states through `CreationAdmission::rejectMatchingSubjectIn()`. Other callers can supply different lists; an empty list checks all states. This is a caller-selected condition, not a fixed database-wide invariant.

### Current caller policies

| Path | Current subject rule |
|---|---|
| Standard authenticator, including automatically approved requests | Reject matching subjects in the four states |
| Other verified authenticators, including Kerberos and directory authentication | Allow subject overlap |
| Newly generated signing-authority certificate | Reject matching subjects in the four states |
| Newly generated administrator certificate | Reject matching subjects in the four states |
| Certificate for a PVACMS service node | Allow subject overlap so nodes can share a subject |
| Loading an existing certificate or using `--preload-cert` | `create(record, CreationAdmission::allowSubjectOverlap(), true)` after existing checks |
| Existing peer synchronization | `writePeer()` inserts or updates without the subject duplicate check |
| Renewal found for the same ordered subject, with `renewal_due != 0` and one of the four states | Updates the existing serial; does not create another certificate row |

Certificate logic maps `CertFactory::allow_duplicates_` to a named admission value; storage neither stores an exemption nor recognizes authenticators. A matching row in one of the four states still blocks a later standard-authenticator creation, regardless of which authenticator issued the earlier certificate. Automatic approval does not grant permission to overlap. `loaded` changes error wording, not admission policy. The serial primary key still applies when subject overlap is allowed.

## Atomic operation

Current operation:

`create(certificate, admission, loaded=false)`

`admission` comes from `CreationAdmission::allowSubjectOverlap()` or `CreationAdmission::rejectMatchingSubjectIn(caller_states)`. Certificate and authentication logic choose the mode and states. They pass a condition to evaluate, not an assertion that an earlier lookup approved the request. Storage neither identifies authenticators nor decides which states are terminal.

The operation returns normally only after commit. Backend failures throw `CreationError`, derived from `std::runtime_error`, retaining existing rejection and write-error text. An empty blocking-state list retains its existing meaning of all states.

| Failure | Meaning |
|---|---|
| `SubjectRejected` | The caller's exact-subject condition found a blocking row |
| `SerialConflict` | Certificate insertion failed on the serial primary key |
| `StorageFailure` | Beginning, querying, writing, or committing failed |

Each error also reports `CreationOutcome::NotCommitted` when no transaction began or rollback is confirmed, otherwise `CreationOutcome::Unconfirmed`. A failed commit followed by automatic transaction closure is conservatively unconfirmed; the provider does not infer a safe outcome from closure alone. A denied or failed rollback is also unconfirmed. These outcomes describe this creation, not independent databases.

An unconfirmed error is not permission to retry with another serial. Automatic connection recovery and reconciliation are not implemented.

The storage implementation performs one transaction:

1. Establish isolation before evaluating the condition, including when no matching row exists.
2. If requested, evaluate the caller's exact-subject and stored-state condition against that transaction's database view.
3. If admission succeeds, insert the certificate, leaving the database's serial primary key or unique constraint authoritative.
4. Insert every ordered organizational-unit row.
5. Commit before returning success; attempt rollback on failure and report whether it is confirmed.

`allowSubjectOverlap()` skips the subject rejection condition, not the serial constraint. A confirmed subject rejection does not become an approval when the caller changes the serial. Storage never changes the signed certificate's serial itself.

Subject admission has no separate public check operation. The private `matchingSubject()` query runs inside creation, and a failed query aborts the transaction instead of admitting an unchecked insertion.

Request-identifier writes remain separate from certificate creation in the extraction; this design does not silently combine them.

### Independent connections to one database

SQLite's existing `BEGIN IMMEDIATE` acquires the database write transaction before the subject query. Competing connections or processes writing that same physical database serialize their writes, so two requests using the standard policy cannot both pass an empty-subject check and insert blocking rows.

An engine with concurrent writers needs serializable transactions, with complete-transaction retry after serialization failure, or equivalent database locking that also protects the absence of matching rows. Ordinary read-committed isolation or locking only rows already returned is insufficient. No subject uniqueness index or persistent subject reservation is required.

Two requests allowing overlap can both commit different serials. With one standard-policy request and one overlap-allowing request, both may commit if the standard request is ordered first; if the overlapping row is in a caller-supplied blocking state before standard admission, the standard request is rejected.

### Independent node databases

A transaction on one node cannot read or lock another node's independent database. Two such nodes can each admit the same subject before synchronization. Each database's serial primary key is also local: two independent databases can each accept the same serial.

Random serial generation reduces collision probability but does not prove cross-node uniqueness. The existing peer path treats an existing serial as an update and does not verify that immutable key and subject fields describe the same certificate.

A strict cross-node serial guarantee or shared standard-authenticator admission requires a shared authoritative database or separate coordination. This extraction adds neither replication nor coordination and does not claim that local transactions provide those guarantees.

Updating an existing serial is legitimate only for the same certificate. A different immutable key or subject must be rejected as a serial collision, not merged into the earlier certificate. The existing peer and import paths do not establish that distinction.

## Interface notes

- `CreationAdmission` replaces the storage operation's boolean and state-list pair.
- The creation operation evaluates the caller-selected condition, returns after commit, and reports a typed `CreationError` on backend failure.
- Permission for subject overlap comes from certificate or authentication logic, not an unrestricted client-selected setting.
- State lists remain caller input; storage does not impose one universal subject policy.
- In-place renewal updates an existing serial rather than issuing another certificate.
- Loading/import and peer ingestion retain their existing higher-level rules; they are not newly routed through the standard-authenticator policy.

## Concurrent-writer checks

Run these through independent connections and separate processes sharing the same database, synchronized before admission, without a shared application lock:

`testcertstorage` runs 25 independent-connection cases and 15 separate-process cases. Each covers checked overlap, permitted overlap, serial collision, failed unit insertion, and failed commit, including complete ordered units and creation after rollback. `testcertstoragewriter` opens its own provider and waits at a pipe-controlled start barrier; process cases require Unix. Existing tests also cover one shared connection.

Error checks interrupt an executing admission query, reject a commit, and deny rollback. They verify typed errors, no unchecked insertion, and an unconfirmed outcome when cleanup cannot be established.

The remaining table includes requirements for future providers; it does not claim that retry, failover, or independent-node coordination is implemented.

| Case | Required result |
|---|---|
| Two standard-policy creations of the same subject into blocking states | One commit and one admission rejection |
| Same subject with different keys or certificate usages | The caller's admission policy, not a global subject constraint |
| Reordered, shorter, repeated, empty, delimiter-containing, or differently cased unit paths | Exactly the existing equality rules |
| Each of the four blocking states; elapsed validity or renewal dates | Matching stored state still blocks |
| Existing nonblocking row; new ordinary blocking row | Creation succeeds |
| Existing blocking row; new ordinary nonblocking row | Creation is rejected, preserving the existing asymmetry |
| Two overlap-allowing creations | Both may commit with distinct serials and complete unit rows |
| Overlap-allowing creation commits before standard admission | Standard creation is rejected |
| Standard admission commits before overlap-allowing creation | Both may commit |
| An earlier standard certificate is revoked while another allowed overlap remains in a caller-supplied blocking state | Another standard creation is rejected |
| In-place renewal | The existing serial remains; no creation admission is repeated |
| A blocking row changes state while another writer creates | Results match a serial execution of the caller's policy |
| Failure after admission, during unit writes, or before commit | Complete rollback; no partial certificate or units |
| Duplicate serial, even with subject overlap allowed | The database serial constraint rejects the insert |
| Serialization failure | The entire transaction, including admission, is evaluated again |
| Independent database files | Demonstrate the local-only guarantee; do not claim cross-node exclusion |

## Existing discrepancies requiring separate review

- `CertificateStatus::isRevokedOrExpired()` groups `EXPIRED`, `REVOKED`, `AUTHORITY_REVOKED`, and `AUTHORITY_EXPIRED`. Creation skips those states, but also skips `UNKNOWN`, which that function does not classify as revoked or expired. Authority states normally change published status without changing the certificate's stored state.
- A certificate past its dates may still block until its stored state changes.
- `findRenewal()` uses exact subject, the four states, and `renewal_due != 0`, excluding the candidate serial. It uses `LIMIT 1` without ordering and does not select by existing key or certificate usage, so allowed overlaps can make the renewal target ambiguous.
- Renewal lookup and update are separate calls; the update does not recheck current state. A revocation between them can be overwritten by a stale renewal.
- Import preserves subject overlap after its current checks; serial insertion still uses the primary key. An already-present serial with a nonzero expiry causes an early return without comparing certificate identity.
- Peer ingestion neither applies standard creation admission nor carries full ordered units. Its same-serial update can overwrite a different certificate's key or subject, and its result reports statement preparation rather than successful commit.

No behavior is changed here. A follow-up needs a renewal target: an explicit existing serial with authorization to renew it, or a key-based selection rule that rejects multiple matches. Matching any subject is ambiguous when overlaps are allowed, and a key alone is not unique. Treatment of stored `UNKNOWN` also needs an explicit decision before broadening the standard policy to every nonterminal value.

## Implementation references

- `../pvacms/pvacms.cpp`: `storeCertificate()`, `onCreateCertificate()`, `createCertAuthCertificate()`, `createAdminClientCert()`, `createServerCertificate()`, `insertLoadedCertIfMissing()`, and `getOriginalCert()`.
- `sqlite/sqlitestorage.cpp`: `matchingSubject()`, `create()`, `findRenewal()`, `updateStatus()`, `renew()`, and `writePeer()`.
- `sqlite/sqliteschema.h` and `sqlite/certsubjectunits.cpp`: stored-state and ordered-subject comparison.
- `../../test/testcertstorage.cpp`, `../../test/certstoragecreation.h`, and `../../test/testcertstoragewriter.cpp`: admission, renewal, rollback, and concurrent creation through shared connections, independent connections, and separate processes.
