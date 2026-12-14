/**
 * Copyright - See the COPYRIGHT that is included with this distribution.
 * pvxs is distributed subject to a Software License Agreement found
 * in file LICENSE that is included with this distribution.
 */

#include <algorithm>
#include <atomic>
#include <condition_variable>
#include <cstdio>
#include <cstring>
#include <limits>
#include <mutex>
#include <stdexcept>
#include <thread>

#ifdef UNIX
#include <cerrno>
#include <csignal>
#include <fcntl.h>
#include <poll.h>
#include <spawn.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;
#endif

#include <epicsUnitTest.h>
#include <testMain.h>

#include <openssl/rand.h>
#include <sqlite3.h>
#include <pvxs/unittest.h>

#include "certfilter.h"
#include "certlist.h"
#include "certstatus.h"
#include "certstoragecreation.h"
#include "certsubjectunits.h"
#include "sqliteschema.h"
#include "sqlitestorage.h"
#include "sqlitestmt.h"

using namespace pvxs;
using namespace cms::cert;
using namespace cms::storage;
using cms::test::certificate;

namespace {

bool refuses(const std::function<void()> &operation) {
    try {
        operation();
    } catch (const std::exception &) {
        return true;
    }
    return false;
}

void execute(sqlite3 *database, const char *sql) {
    char *message = nullptr;
    const auto result = sqlite3_exec(database, sql, nullptr, nullptr, &message);
    const std::string error = message ? message : "";
    sqlite3_free(message);
    if (result != SQLITE_OK) throw std::runtime_error(error);
}

int64_t number(sqlite3 *database, const char *sql) {
    SqliteStmt statement;
    if (sqlite3_prepare_v2(database, sql, -1, statement.acquire(), nullptr) != SQLITE_OK)
        throw std::runtime_error(sqlite3_errmsg(database));
    if (sqlite3_step(statement) != SQLITE_ROW) throw std::runtime_error("No query result");
    return sqlite3_column_int64(statement, 0);
}

struct NativeDatabase {
    sqlite3 *database{nullptr};
    StoragePtr provider;
    explicit NativeDatabase(bool initialize = true, const std::string &filename = ":memory:") {
        if (sqlite3_open(filename.c_str(), &database) != SQLITE_OK) throw std::runtime_error("Cannot open fixture");
        if (initialize) {
            execute(database, SQL_CREATE_DB_FILE);
            execute(database, SQL_CREATE_REQUEST_ID_TABLE);
            execute(database, SQL_CREATE_SUBJECT_UNITS_TABLE);
        }
        provider = borrowSqliteStorage(database);
    }
    ~NativeDatabase() {
        provider.reset();
        sqlite3_close(database);
    }
    NativeDatabase(const NativeDatabase &) = delete;
    NativeDatabase &operator=(const NativeDatabase &) = delete;
};

struct TemporaryDatabase {
    std::string filename{"testcertstorage_"};
    TemporaryDatabase() {
        unsigned char random[16];
        if (RAND_bytes(random, sizeof(random)) != 1) throw std::runtime_error("Cannot name fixture");
        const char *hex = "0123456789abcdef";
        for (const auto value : random) {
            filename += hex[value >> 4];
            filename += hex[value & 15];
        }
        filename += ".db";
    }
    ~TemporaryDatabase() {
        std::remove(filename.c_str());
        std::remove((filename + "-wal").c_str());
        std::remove((filename + "-shm").c_str());
    }
};

const std::vector<int> active{VALID, PENDING_APPROVAL, PENDING_RENEWAL, PENDING};
const auto checked_admission = CreationAdmission::rejectMatchingSubjectIn(active);
const auto allowed_overlap = CreationAdmission::allowSubjectOverlap();

std::vector<Certificate> listed(CertificateStorage &provider, ListView view = ListView::All,
                                 int64_t now = 1000, int64_t window = 100, const CertFilter *filter = nullptr) {
    std::vector<Certificate> result;
    provider.list(view, now, window, filter, [&](const Certificate &record) {
        result.push_back(record);
        return true;
    });
    return result;
}

void testDefaultAndPersistence() {
    testDiag("Default provider preserves records, identifiers, and long dates");
    TemporaryDatabase file;
    auto provider = openCertificateStorage(file.filename);
    testOk1(!provider->status(1).recorded);
    testEq(provider->validity(1).not_after, int64_t(0));
    testEq(provider->skid(1), std::string{});
    testEq(provider->commonName(1), std::string{});
    testEq(provider->requestId(1), std::string{});
    testOk1(!provider->nodeRevoked("01234567"));

    auto record = certificate(std::numeric_limits<uint64_t>::max());
    record.not_before = 2200000000LL;
    record.not_after = 4400000000LL;
    record.renew_by = 3300000000LL;
    record.units = {"staff, '%' _", "controls"};
    record.ou = record.units.front();
    provider->create(record, checked_admission);
    const auto status = provider->status(record.serial);
    testOk1(status.recorded);
    testEq(status.status, int(VALID));
    testEq(status.status_date, record.status_date);
    const auto validity = provider->validity(record.serial);
    testEq(validity.not_before, record.not_before);
    testEq(validity.not_after, record.not_after);
    testEq(validity.renew_by, record.renew_by);
    testEq(provider->skid(record.serial), record.skid);
    testEq(provider->commonName(record.serial), record.cn);
    provider->storeRequestId(record.serial, "ABCDEFGH12345678", "digest", 123);
    testEq(provider->requestId(record.serial), std::string("ABCDEFGH12345678"));
    testOk1(refuses([&] { provider->storeRequestId(record.serial, "replacement", "other", 124); }));
    testEq(provider->requestId(record.serial), std::string("ABCDEFGH12345678"));
    const auto rows = listed(*provider);
    testEq(rows.size(), size_t(1));
    testEq(rows.front().serial, record.serial);
    testOk1(rows.front().units == record.units);
    testEq(rows.front().created_date, record.created_date);
    testEq(rows.front().key_usage, record.key_usage);
    testEq(rows.front().extended_key_usage, record.extended_key_usage);
    provider.reset();
    provider = openCertificateStorage(file.filename);
    testOk1(provider->status(record.serial).recorded);
    testEq(provider->requestId(record.serial), std::string("ABCDEFGH12345678"));
    testOk1(listed(*provider).front().units == record.units);
}

void testDuplicatesAndConditions() {
    testDiag("Duplicate identities retain ordered units and existing status conditions");
    NativeDatabase fixture;
    auto &provider = *fixture.provider;
    auto first = certificate();
    provider.create(first, checked_admission);
    auto second = certificate(2);
    testOk1(refuses([&] { provider.create(second, checked_admission); }));
    testOk1(!provider.status(2).recorded);
    second.units = {"controls", "staff"};
    second.ou = second.units.front();
    provider.create(second, checked_admission);
    testOk1(provider.status(2).recorded);
    auto third = certificate(3);
    provider.create(third, allowed_overlap);
    testOk1(provider.status(3).recorded);
    testEq(number(fixture.database, "SELECT COUNT(*) FROM cert_subject_units"), int64_t(6));
    testOk1(refuses([&] { provider.create(first, allowed_overlap); }));
    testEq(number(fixture.database, "SELECT COUNT(*) FROM certs"), int64_t(3));
    testEq(number(fixture.database, "SELECT COUNT(*) FROM cert_subject_units"), int64_t(6));

    provider.updateStatus(1, REVOKED, 0, 200, {VALID});
    provider.updateStatus(3, REVOKED, 0, 200, {VALID});
    testOk1(!refuses([&] { provider.create(certificate(4), checked_admission); }));
    testOk1(provider.nodeRevoked("01234567"));
    testOk1(!provider.nodeRevoked("ffffffff"));
    testOk1(refuses([&] { provider.updateStatus(1, VALID, 1, 201, active); }));
    testEq(provider.status(1).status, int(REVOKED));
    testEq(provider.status(1).status_date, int64_t(200));
    testOk1(refuses([&] { provider.updateStatus(99, VALID, 1, 200, active); }));
}

void testApprovalAndRenewal() {
    testDiag("Approval and renewal preserve metadata and existing update rules");
    NativeDatabase fixture;
    auto record = certificate();
    record.status = PENDING_APPROVAL;
    record.approved = 0;
    fixture.provider->create(record, checked_admission);
    testOk1(!fixture.provider->previouslyApproved(record));
    fixture.provider->updateStatus(1, VALID, 1, 200, {PENDING_APPROVAL});
    testOk1(fixture.provider->previouslyApproved(record));
    auto other = record;
    other.units = {"controls", "staff"};
    testOk1(!fixture.provider->previouslyApproved(other));
    testOk1(refuses([&] { fixture.provider->updateStatus(1, REVOKED, 0, 201, {PENDING_APPROVAL}); }));
    fixture.provider->renew(1, VALID, 0, 300);
    testEq(number(fixture.database, "SELECT renewal_due FROM certs"), int64_t(1));
    testEq(fixture.provider->validity(1).renew_by, record.renew_by);
    Certificate renewed;
    testOk1(fixture.provider->findRenewal(record, 2, active, renewed));
    testEq(renewed.serial, uint64_t(1));
    testEq(renewed.not_after, record.not_after);
    testOk1(!fixture.provider->findRenewal(record, 1, active, renewed));
    testOk1(!fixture.provider->findRenewal(other, 2, active, renewed));
    fixture.provider->renew(1, VALID, 1900, 400);
    testEq(fixture.provider->validity(1).renew_by, int64_t(1900));
    testEq(number(fixture.database, "SELECT renewal_due FROM certs"), int64_t(0));
    testEq(number(fixture.database, "SELECT created_date FROM certs"), record.created_date);
    testOk1(!fixture.provider->findRenewal(record, 2, active, renewed));
    fixture.provider->touch(1, 500);
    testEq(fixture.provider->status(1).status_date, int64_t(500));
    testEq(fixture.provider->status(1).status, int(VALID));
    testOk1(refuses([&] { fixture.provider->renew(99, VALID, 1900, 400); }));
    testOk1(refuses([&] { fixture.provider->touch(99, 500); }));
    testOk1(sqlite3_next_stmt(fixture.database, nullptr) == nullptr);
}

void testRollbackAndErrors() {
    testDiag("Failed unit writes and failed commits roll back the certificate transaction");
    NativeDatabase fixture;
    auto record = certificate();
    execute(fixture.database,
            "CREATE TRIGGER reject_unit BEFORE INSERT ON cert_subject_units "
            "WHEN NEW.position=1 BEGIN SELECT RAISE(ABORT, 'rejected unit'); END");
    testOk1(refuses([&] { fixture.provider->create(record, checked_admission); }));
    testEq(number(fixture.database, "SELECT COUNT(*) FROM certs"), int64_t(0));
    testEq(number(fixture.database, "SELECT COUNT(*) FROM cert_subject_units"), int64_t(0));
    testOk1(sqlite3_get_autocommit(fixture.database));
    testOk1(sqlite3_next_stmt(fixture.database, nullptr) == nullptr);
    execute(fixture.database, "DROP TRIGGER reject_unit");
    sqlite3_commit_hook(fixture.database, [](void *) { return 1; }, nullptr);
    testOk1(refuses([&] { fixture.provider->create(record, checked_admission); }));
    testEq(number(fixture.database, "SELECT COUNT(*) FROM certs"), int64_t(0));
    testEq(number(fixture.database, "SELECT COUNT(*) FROM cert_subject_units"), int64_t(0));
    testOk1(sqlite3_get_autocommit(fixture.database));
    sqlite3_commit_hook(fixture.database, nullptr, nullptr);
    fixture.provider->create(record, checked_admission);
    testOk1(fixture.provider->status(1).recorded);
    execute(fixture.database, "PRAGMA query_only=ON");
    testOk1(refuses([&] { fixture.provider->updateStatus(1, REVOKED, 0, 200, {VALID}); }));
    testEq(fixture.provider->status(1).status, int(VALID));
    testEq(fixture.provider->status(1).status_date, record.status_date);
    execute(fixture.database, "PRAGMA query_only=OFF");
    fixture.provider->updateStatus(1, REVOKED, 0, 200, {VALID});
    testEq(fixture.provider->status(1).status, int(REVOKED));
    testOk1(sqlite3_next_stmt(fixture.database, nullptr) == nullptr);
    TemporaryDatabase missing;
    testOk1(refuses([&] { openCertificateStorage(missing.filename + "/certs.db"); }));
    testOk1(refuses([&] { borrowSqliteStorage(nullptr); }));
}

void testUnavailableTables() {
    testDiag("Missing tables retain each operation's existing failure behavior");
    NativeDatabase fixture(false);
    auto &provider = *fixture.provider;
    const auto record = certificate();
    testOk1(refuses([&] { provider.status(1); }));
    testOk1(refuses([&] { provider.validity(1); }));
    testEq(provider.skid(1), std::string{});
    testEq(provider.commonName(1), std::string{});
    testOk1(!provider.nodeRevoked("01234567"));
    testOk1(refuses([&] { provider.previouslyApproved(record); }));
    testOk1(refuses([&] { provider.create(record, checked_admission); }));
    testOk1(sqlite3_get_autocommit(fixture.database));
    testOk1(refuses([&] { provider.create(record, allowed_overlap, true); }));
    testOk1(sqlite3_get_autocommit(fixture.database));
    Certificate found_record;
    testOk1(!provider.findRenewal(record, 2, active, found_record));
    testOk1(refuses([&] { provider.updateStatus(1, REVOKED, 0, 100, active); }));
    testOk1(refuses([&] { provider.renew(1, VALID, 1900, 100); }));
    testOk1(refuses([&] { provider.touch(1, 100); }));
    testOk1(refuses([&] { provider.requestId(1); }));
    testOk1(refuses([&] { provider.storeRequestId(1, "request", "digest", 100); }));
    testOk1(refuses([&] { listed(provider); }));
    StatusEntry entry;
    testOk1(!provider.next(MonitorSelection::BecomingValid, 100, active, entry));
    testOk1(provider.answerable(100).empty());
    testOk1(refuses([&] { provider.snapshot(); }));
    testOk1(refuses([&] { provider.readForSync(1, found_record); }));
    bool found = false;
    int status = UNKNOWN;
    testOk1(!provider.peerStatus(1, found, status));
    testOk1(!provider.writePeer(record, false));
    testOk1(sqlite3_next_stmt(fixture.database, nullptr) == nullptr);
    fixture.provider.reset();
    execute(fixture.database, "CREATE TABLE still_open(value INTEGER)");
    testEq(number(fixture.database, "SELECT COUNT(*) FROM still_open"), int64_t(0));
}

void testMigration() {
    testDiag("Opening an old database migrates once without changing existing records");
    TemporaryDatabase file;
    sqlite3 *old = nullptr;
    if (sqlite3_open(file.filename.c_str(), &old) != SQLITE_OK) throw std::runtime_error("Cannot open fixture");
    execute(old, "CREATE TABLE certs(serial INTEGER PRIMARY KEY, skid TEXT, CN TEXT, O TEXT, OU TEXT, C TEXT,"
                 " approved INTEGER, not_before INTEGER, not_after INTEGER, renew_by INTEGER,"
                 " renewal_due INTEGER, status INTEGER, status_date INTEGER)");
    execute(old, "INSERT INTO certs VALUES(1, 'key', 'old', 'lab', 'controls', 'US', 1, 100, 2000, 1800, 0, 1, 100)");
    sqlite3_close(old);
    {
        auto provider = openCertificateStorage(file.filename);
        const auto rows = listed(*provider);
        testEq(rows.size(), size_t(1));
        testEq(rows.front().cn, std::string("old"));
        testEq(rows.front().created_date, int64_t(100));
        testEq(rows.front().key_usage, std::string{});
        testEq(rows.front().extended_key_usage, std::string{});
        testOk1(rows.front().units == std::vector<std::string>{"controls"});
        testEq(provider->requestId(1), std::string{});
        provider->renew(1, VALID, 1900, 300);
    }
    {
        auto provider = openCertificateStorage(file.filename);
        const auto rows = listed(*provider);
        testEq(rows.size(), size_t(1));
        testEq(rows.front().created_date, int64_t(100));
        testEq(rows.front().renew_by, int64_t(1900));
        testOk1(rows.front().units == std::vector<std::string>{"controls"});
    }
    if (sqlite3_open(file.filename.c_str(), &old) != SQLITE_OK) throw std::runtime_error("Cannot reopen fixture");
    testEq(number(old, "SELECT COUNT(*) FROM cert_subject_units"), int64_t(1));
    testEq(number(old, "PRAGMA user_version"), int64_t(0));
    sqlite3_close(old);
}

void testMonitorSelection() {
    testDiag("Monitor selection retains each existing boundary and midpoint");
    for (const auto selection : {MonitorSelection::BecomingValid, MonitorSelection::Expiring,
                                 MonitorSelection::RenewalDue, MonitorSelection::RenewalHint,
                                 MonitorSelection::StatusRefresh}) {
        NativeDatabase fixture;
        auto record = certificate();
        int64_t threshold = 1000;
        switch (selection) {
            case MonitorSelection::BecomingValid: record.status = PENDING; record.not_before = threshold; break;
            case MonitorSelection::Expiring: record.not_after = threshold; break;
            case MonitorSelection::RenewalDue: record.renew_by = threshold; break;
            case MonitorSelection::RenewalHint: threshold = 950; break;
            case MonitorSelection::StatusRefresh: record.status_date = 1000; threshold = 1030; break;
        }
        fixture.provider->create(record, checked_admission);
        StatusEntry entry;
        const std::vector<int> states{record.status};
        testOk1(!fixture.provider->next(selection, threshold - 1, states, entry, 60));
        testOk1(fixture.provider->next(selection, threshold, states, entry, 60));
        testEq(entry.serial, uint64_t(1));
        testOk1(!fixture.provider->next(selection, threshold, {REVOKED}, entry, 60));
    }
    NativeDatabase fixture;
    auto record = certificate();
    record.not_after = 1000;
    fixture.provider->create(record, checked_admission);
    StatusEntry entry;
    testOk1(!fixture.provider->next(MonitorSelection::Expiring, 1000, active, entry, 0, "other"));
    testOk1(fixture.provider->next(MonitorSelection::Expiring, 1000, active, entry, 0, record.skid));
    testEq(fixture.provider->answerable(999).size(), size_t(1));
    testEq(fixture.provider->answerable(1000).size(), size_t(0));
}

void testListingsAndPeerRecords() {
    testDiag("Listings retain their order and filters; peer records retain their existing fields");
    NativeDatabase fixture;
    auto first = certificate(1);
    first.not_after = 1050;
    fixture.provider->create(first, allowed_overlap);
    auto second = certificate(2);
    second.cn = "newer";
    second.status = PENDING_APPROVAL;
    second.created_date = 200;
    fixture.provider->create(second, allowed_overlap);
    auto rows = listed(*fixture.provider);
    testEq(rows.size(), size_t(2));
    testEq(rows[0].serial, uint64_t(2));
    testEq(rows[1].serial, uint64_t(1));
    testEq(listed(*fixture.provider, ListView::PendingApproval).front().serial, uint64_t(2));
    testEq(listed(*fixture.provider, ListView::Expiring).front().serial, uint64_t(1));
    auto filter = CertFilter::parse("name:newer and unit:controls", 1000);
    testEq(listed(*fixture.provider, ListView::All, 1000, 100, &filter).size(), size_t(1));
    unsigned visited = 0;
    fixture.provider->list(ListView::All, 1000, 0, nullptr, [&](const Certificate &) {
        ++visited;
        return false;
    });
    testEq(visited, unsigned(1));
    testOk1(refuses([&] {
        fixture.provider->list(ListView::All, 1000, 0, nullptr, [](const Certificate &) -> bool {
            throw std::runtime_error("visitor failure");
        });
    }));
    testOk1(sqlite3_next_stmt(fixture.database, nullptr) == nullptr);
    testEq(fixture.provider->snapshot().size(), size_t(2));
    Certificate peer;
    testOk1(fixture.provider->readForSync(1, peer));
    testEq(peer.ou, first.ou);
    testOk1(!fixture.provider->readForSync(99, peer));
    bool found = true;
    int state = UNKNOWN;
    testOk1(fixture.provider->peerStatus(99, found, state));
    testOk1(!found);
    peer = certificate(std::numeric_limits<uint64_t>::max());
    peer.cn = "peer";
    peer.renewal_due = 2;
    testOk1(fixture.provider->writePeer(peer, false));
    Certificate stored;
    testOk1(fixture.provider->readForSync(peer.serial, stored));
    testEq(stored.serial, peer.serial);
    testEq(stored.renewal_due, int(2));
    testEq(listed(*fixture.provider).back().created_date, peer.not_before);
    peer.not_before = 200;
    peer.renew_by = 1900;
    testOk1(fixture.provider->writePeer(peer, true));
    testEq(fixture.provider->validity(peer.serial).renew_by, int64_t(1900));
    auto peer_filter = CertFilter::parse("name:peer", 1000);
    testEq(listed(*fixture.provider, ListView::All, 1000, 0, &peer_filter).front().created_date, int64_t(100));
    execute(fixture.database, "PRAGMA query_only=ON");
    peer.status = REVOKED;
    testOk1(fixture.provider->writePeer(peer, true));
    testEq(fixture.provider->status(peer.serial).status, int(VALID));
    execute(fixture.database, "PRAGMA query_only=OFF");
    execute(fixture.database, "DROP TABLE cert_request_ids");
    testOk1(refuses([&] { fixture.provider->storeRequestId(1, "request", "digest", 100); }));
    testOk1(fixture.provider->status(1).recorded);
    testOk1(sqlite3_next_stmt(fixture.database, nullptr) == nullptr);
}

void testConcurrentCreation() {
    testDiag("Concurrent requests cannot interleave one connection's creation transactions");
    NativeDatabase fixture;
    std::atomic<unsigned> created{0}, refused{0};
    auto create = [&](uint64_t serial) {
        try {
            fixture.provider->create(certificate(serial), checked_admission);
            ++created;
        } catch (const std::runtime_error &) {
            ++refused;
        }
    };
    std::thread first(create, 1);
    std::thread second(create, 2);
    first.join();
    second.join();
    testEq(created.load(), unsigned(1));
    testEq(refused.load(), unsigned(1));
    testEq(number(fixture.database, "SELECT COUNT(*) FROM certs"), int64_t(1));
    testEq(number(fixture.database, "SELECT COUNT(*) FROM cert_subject_units"), int64_t(2));
    testOk1(sqlite3_get_autocommit(fixture.database));
}

void testAdmissionPolicy() {
    testDiag("Creation uses caller-selected stored states without a subject constraint");
    for (const auto state : {UNKNOWN, VALID, PENDING, PENDING_APPROVAL, PENDING_RENEWAL,
                             EXPIRED, REVOKED, AUTHORITY_REVOKED, AUTHORITY_EXPIRED}) {
        NativeDatabase fixture;
        auto prior = certificate();
        prior.status = state;
        fixture.provider->create(prior, allowed_overlap);
        std::string error;
        const auto result = cms::test::tryCreate(*fixture.provider, certificate(2), checked_admission, error);
        const bool blocking = std::find(active.begin(), active.end(), state) != active.end();
        testEq(int(result), int(blocking ? cms::test::AdmissionRejected : cms::test::Committed));
        testEq(listed(*fixture.provider).size(), size_t(blocking ? 1 : 2));
    }

    NativeDatabase fixture;
    auto prior = certificate();
    prior.status = REVOKED;
    fixture.provider->create(prior, allowed_overlap);
    std::string error;
    testEq(int(cms::test::tryCreate(*fixture.provider, certificate(2),
                                   CreationAdmission::rejectMatchingSubjectIn({REVOKED}), error)),
           int(cms::test::AdmissionRejected));
    testEq(int(cms::test::tryCreate(*fixture.provider, certificate(2),
                                   CreationAdmission::rejectMatchingSubjectIn({}), error)),
           int(cms::test::AdmissionRejected));
    fixture.provider->create(certificate(2), checked_admission);
    fixture.provider->create(certificate(3), allowed_overlap);
    testEq(int(cms::test::tryCreate(*fixture.provider, certificate(4), checked_admission, error)),
           int(cms::test::AdmissionRejected));
    auto incoming = certificate(5);
    incoming.status = EXPIRED;
    testEq(int(cms::test::tryCreate(*fixture.provider, incoming, checked_admission, error)),
           int(cms::test::AdmissionRejected));
}

CreationError creationFailure(const std::function<void()> &operation) {
    try {
        operation();
    } catch (const CreationError &error) {
        return error;
    }
    throw std::runtime_error("Creation did not report its failure");
}

void testCreationOutcomes() {
    testDiag("Creation reports typed failures and only confirmed rollback");
    NativeDatabase fixture;
    fixture.provider->create(certificate(), allowed_overlap);
    auto error = creationFailure([&] { fixture.provider->create(certificate(2), checked_admission); });
    testOk1(error.failure() == CreationFailure::SubjectRejected);
    testOk1(error.outcome() == CreationOutcome::NotCommitted);
    testOk1(std::string(error.what()).find("Duplicate Certificate Subject:") == 0);
    error = creationFailure([&] { fixture.provider->create(certificate(), allowed_overlap); });
    testOk1(error.failure() == CreationFailure::SerialConflict);
    testOk1(error.outcome() == CreationOutcome::NotCommitted);
    testOk1(std::string(error.what()).find("UNIQUE constraint failed: certs.serial") != std::string::npos);

    struct InterruptedQuery {
        sqlite3 *database;
        bool interrupted;
    } query{fixture.database, false};
    sqlite3_progress_handler(fixture.database, 1, [](void *raw) {
        auto &query = *static_cast<InterruptedQuery *>(raw);
        if (query.interrupted) return 0;
        for (auto statement = sqlite3_next_stmt(query.database, nullptr); statement;
             statement = sqlite3_next_stmt(query.database, statement)) {
            const auto sql = sqlite3_sql(statement);
            if (sqlite3_stmt_busy(statement) && sql && std::strncmp(sql, "SELECT COUNT(*)", 15) == 0) {
                query.interrupted = true;
                return 1;
            }
        }
        return 0;
    }, &query);
    error = creationFailure([&] { fixture.provider->create(certificate(2), checked_admission); });
    sqlite3_progress_handler(fixture.database, 0, nullptr, nullptr);
    testOk1(query.interrupted);
    testOk1(error.failure() == CreationFailure::StorageFailure);
    testOk1(error.outcome() == CreationOutcome::NotCommitted);
    testEq(number(fixture.database, "SELECT COUNT(*) FROM certs"), int64_t(1));
    testEq(number(fixture.database, "SELECT COUNT(*) FROM cert_subject_units"), int64_t(2));

    sqlite3_commit_hook(fixture.database, [](void *) { return 1; }, nullptr);
    error = creationFailure([&] { fixture.provider->create(certificate(2), allowed_overlap); });
    sqlite3_commit_hook(fixture.database, nullptr, nullptr);
    testOk1(error.failure() == CreationFailure::StorageFailure);
    testOk1(error.outcome() == CreationOutcome::Unconfirmed);
    testEq(number(fixture.database, "SELECT COUNT(*) FROM certs"), int64_t(1));
    testEq(number(fixture.database, "SELECT COUNT(*) FROM cert_subject_units"), int64_t(2));

    execute(fixture.database,
            "CREATE TRIGGER reject_unit BEFORE INSERT ON cert_subject_units "
            "WHEN NEW.position=1 BEGIN SELECT RAISE(ABORT, 'rejected unit'); END");
    sqlite3_set_authorizer(fixture.database, [](void *, int operation, const char *name,
                                               const char *, const char *, const char *) {
        return operation == SQLITE_TRANSACTION && name && std::strcmp(name, "ROLLBACK") == 0
                   ? SQLITE_DENY : SQLITE_OK;
    }, nullptr);
    error = creationFailure([&] { fixture.provider->create(certificate(2), allowed_overlap); });
    sqlite3_set_authorizer(fixture.database, nullptr, nullptr);
    testOk1(error.failure() == CreationFailure::StorageFailure);
    testOk1(error.outcome() == CreationOutcome::Unconfirmed);
    testOk1(!sqlite3_get_autocommit(fixture.database));
    execute(fixture.database, "ROLLBACK");
    testEq(number(fixture.database, "SELECT COUNT(*) FROM certs"), int64_t(1));
    testEq(number(fixture.database, "SELECT COUNT(*) FROM cert_subject_units"), int64_t(2));
    execute(fixture.database, "DROP TRIGGER reject_unit");
    fixture.provider->create(certificate(2), allowed_overlap);
    testOk1(fixture.provider->status(2).recorded);
}

struct CreationCase {
    const char *name;
    bool overlap;
    bool same_serial;
    bool fail_units;
    bool fail_commit;
    std::vector<int> expected;
};

const CreationCase creation_cases[]{
    {"checked overlap", false, false, false, false, {cms::test::Committed, cms::test::AdmissionRejected}},
    {"permitted overlap", true, false, false, false, {cms::test::Committed, cms::test::Committed}},
    {"serial collision", true, true, false, false, {cms::test::Committed, cms::test::SerialConflict}},
    {"failed unit writes", false, false, true, false, {cms::test::StorageFailure, cms::test::StorageFailure}},
    {"failed commits", false, false, false, true, {cms::test::StorageFailure, cms::test::StorageFailure}},
};

void prepareCreationFailure(NativeDatabase &database, const CreationCase &scenario) {
    if (scenario.fail_units)
        execute(database.database,
                "CREATE TRIGGER reject_unit BEFORE INSERT ON cert_subject_units "
                "WHEN NEW.position=1 BEGIN SELECT RAISE(ABORT, 'rejected unit'); END");
    if (scenario.fail_commit)
        execute(database.database,
                "CREATE TABLE commit_parent(id INTEGER PRIMARY KEY); "
                "CREATE TABLE commit_child(id INTEGER REFERENCES commit_parent(id) DEFERRABLE INITIALLY DEFERRED); "
                "CREATE TRIGGER reject_commit AFTER INSERT ON cert_subject_units "
                "WHEN NEW.position=1 BEGIN INSERT INTO commit_child VALUES(1); END");
}

void checkCreationCase(CertificateStorage &provider, NativeDatabase &database,
                       const CreationCase &scenario, std::vector<int> results) {
    std::sort(results.begin(), results.end());
    testOk1(results == scenario.expected);
    const auto committed = std::count(results.begin(), results.end(), int(cms::test::Committed));
    const auto rows = listed(provider);
    testEq(rows.size(), size_t(committed));
    testEq(number(database.database, "SELECT COUNT(*) FROM cert_subject_units"), int64_t(committed * 2));
    for (const auto &row : rows) testOk1(row.units == certificate().units);
    if (scenario.fail_units || scenario.fail_commit) {
        if (scenario.fail_units) execute(database.database, "DROP TRIGGER reject_unit");
        if (scenario.fail_commit) {
            testEq(number(database.database, "SELECT COUNT(*) FROM commit_child"), int64_t(0));
            execute(database.database, "DROP TRIGGER reject_commit; DROP TABLE commit_child; DROP TABLE commit_parent");
        }
        provider.create(certificate(), checked_admission);
        testEq(listed(provider).size(), size_t(1));
        testOk1(listed(provider).front().units == certificate().units);
    }
}

void testIndependentConnections() {
    testDiag("Independent connections serialize admission and roll back failed creation");
    for (unsigned repeat = 0; repeat < 5; ++repeat) {
        for (const auto &scenario : creation_cases) {
            testDiag("Connection creation: %s, run %u", scenario.name, repeat + 1);
            TemporaryDatabase file;
            auto first = openCertificateStorage(file.filename);
            auto second = openCertificateStorage(file.filename);
            NativeDatabase inspection(false, file.filename);
            prepareCreationFailure(inspection, scenario);
            const auto admission = scenario.overlap ? allowed_overlap : checked_admission;
            std::mutex mutex;
            std::condition_variable changed;
            unsigned ready = 0;
            bool released = false;
            std::vector<int> results(2, cms::test::StorageFailure);
            std::string errors[2];
            auto create = [&](CertificateStorage &provider, unsigned index) {
                {
                    std::unique_lock<std::mutex> lock(mutex);
                    ++ready;
                    changed.notify_all();
                    changed.wait(lock, [&] { return released; });
                }
                auto record = certificate(scenario.same_serial ? 1 : index + 1);
                record.skid += std::to_string(index);
                results[index] = cms::test::tryCreate(provider, record, admission, errors[index]);
            };
            std::thread one(create, std::ref(*first), 0);
            std::thread two(create, std::ref(*second), 1);
            {
                std::unique_lock<std::mutex> lock(mutex);
                changed.wait(lock, [&] { return ready == 2; });
                released = true;
            }
            changed.notify_all();
            one.join();
            two.join();
            for (const auto &error : errors)
                if (!error.empty()) testDiag("Creation outcome: %s", error.c_str());
            checkCreationCase(*second, inspection, scenario, results);
        }
    }
}

#ifdef UNIX
class CreationProcess {
public:
    CreationProcess(const std::string &filename, uint64_t serial, bool overlap) {
        int input[2], output[2];
        if (pipe(input) != 0) throw std::runtime_error("Cannot create writer input");
        if (pipe(output) != 0) {
            close(input[0]);
            close(input[1]);
            throw std::runtime_error("Cannot create writer output");
        }
        input_ = input[1];
        output_ = output[0];
        int error = 0;
        for (const auto descriptor : {input[0], input[1], output[0], output[1]})
            if (fcntl(descriptor, F_SETFD, FD_CLOEXEC) != 0) error = errno;
        posix_spawn_file_actions_t actions;
        const auto initialized = posix_spawn_file_actions_init(&actions);
        if (initialized == 0) {
            if (!error) error = posix_spawn_file_actions_adddup2(&actions, input[0], STDIN_FILENO);
            if (!error) error = posix_spawn_file_actions_adddup2(&actions, output[1], STDOUT_FILENO);
            for (const auto descriptor : {input[0], input[1], output[0], output[1]})
                if (!error) error = posix_spawn_file_actions_addclose(&actions, descriptor);
            std::string program("./testcertstoragewriter"), serial_text(std::to_string(serial));
            std::string mode(overlap ? "allow" : "reject");
            char *arguments[]{&program[0], const_cast<char *>(filename.c_str()), &serial_text[0], &mode[0], nullptr};
            pid_t spawned = -1;
            if (!error) error = posix_spawn(&spawned, program.c_str(), &actions, nullptr, arguments, environ);
            if (!error) pid_ = spawned;
            posix_spawn_file_actions_destroy(&actions);
        } else {
            error = initialized;
        }
        close(input[0]);
        close(output[1]);
        try {
            if (error) throw std::runtime_error(std::string("Cannot start storage writer: ") + strerror(error));
            if (readByte() != 'R') throw std::runtime_error("Storage writer did not reach admission barrier");
        } catch (...) {
            stop();
            throw;
        }
    }
    ~CreationProcess() { stop(); }
    CreationProcess(const CreationProcess &) = delete;
    CreationProcess &operator=(const CreationProcess &) = delete;
    void release() {
        ssize_t written;
        do {
            written = write(input_, "G", 1);
        } while (written < 0 && errno == EINTR);
        if (written != 1) throw std::runtime_error("Cannot release storage writer");
    }
    int finish() {
        const auto result = readByte();
        int status = 0;
        pid_t waited;
        do {
            waited = waitpid(pid_, &status, 0);
        } while (waited < 0 && errno == EINTR);
        if (waited != pid_) throw std::runtime_error("Cannot wait for storage writer");
        pid_ = -1;
        if (!WIFEXITED(status) || WEXITSTATUS(status) != 0)
            throw std::runtime_error("Storage writer failed");
        if (result != '0' && result != '2' && result != '3' && result != '4')
            throw std::runtime_error("Invalid storage writer outcome");
        return result - '0';
    }

private:
    pid_t pid_{-1};
    int input_{-1}, output_{-1};
    char readByte() {
        pollfd descriptor{output_, POLLIN, 0};
        int ready;
        do {
            ready = poll(&descriptor, 1, 10000);
        } while (ready < 0 && errno == EINTR);
        char value;
        ssize_t count = -1;
        if (ready > 0) {
            do {
                count = read(output_, &value, 1);
            } while (count < 0 && errno == EINTR);
        }
        if (count != 1) throw std::runtime_error("Storage writer closed or timed out");
        return value;
    }
    void stop() {
        if (pid_ > 0) {
            kill(pid_, SIGKILL);
            while (waitpid(pid_, nullptr, 0) < 0 && errno == EINTR) {}
            pid_ = -1;
        }
        if (input_ >= 0) close(input_);
        if (output_ >= 0) close(output_);
        input_ = output_ = -1;
    }
};
#endif

void testIndependentProcesses() {
#ifdef UNIX
    testDiag("Separate processes share database admission, not application locks");
    for (unsigned repeat = 0; repeat < 3; ++repeat) {
        for (const auto &scenario : creation_cases) {
            testDiag("Process creation: %s, run %u", scenario.name, repeat + 1);
            TemporaryDatabase file;
            auto provider = openCertificateStorage(file.filename);
            NativeDatabase inspection(false, file.filename);
            prepareCreationFailure(inspection, scenario);
            CreationProcess one(file.filename, 1, scenario.overlap);
            CreationProcess two(file.filename, scenario.same_serial ? 1 : 2, scenario.overlap);
            one.release();
            two.release();
            const auto first = one.finish();
            const auto second = two.finish();
            checkCreationCase(*provider, inspection, scenario, {first, second});
        }
    }
#else
    testSkip(1, "Separate-process creation tests require Unix");
#endif
}

class ListingStorage final : public CertificateStorage {
public:
    mutable unsigned visits{0};
    RecordedStatus status(uint64_t) const override { return {}; }
    Validity validity(uint64_t) const override { throw std::logic_error("Unexpected read"); }
    std::string skid(uint64_t) const override { throw std::logic_error("Unexpected read"); }
    std::string commonName(uint64_t) const override { throw std::logic_error("Unexpected read"); }
    bool nodeRevoked(const std::string &) const override { throw std::logic_error("Unexpected read"); }
    bool previouslyApproved(const Subject &) const override { throw std::logic_error("Unexpected read"); }
    void create(const Certificate &, const CreationAdmission &, bool) override { throw std::logic_error("Unexpected write"); }
    bool findRenewal(const Subject &, uint64_t, const std::vector<int> &, Certificate &) const override { throw std::logic_error("Unexpected read"); }
    void updateStatus(uint64_t, int, int, int64_t, const std::vector<int> &) override { throw std::logic_error("Unexpected write"); }
    void renew(uint64_t, int, int64_t, int64_t) override { throw std::logic_error("Unexpected write"); }
    void touch(uint64_t, int64_t) override { throw std::logic_error("Unexpected write"); }
    std::string requestId(uint64_t) const override { throw std::logic_error("Unexpected read"); }
    void storeRequestId(uint64_t, const std::string &, const std::string &, int64_t) override { throw std::logic_error("Unexpected write"); }
    void list(ListView, int64_t, int64_t, const CertFilter *,
              const std::function<bool(const Certificate &)> &visit) const override {
        ++visits;
        auto record = certificate(42);
        record.request_id = "private request";
        visit(record);
    }
    bool next(MonitorSelection, int64_t, const std::vector<int> &, StatusEntry &, int64_t,
              const std::string &) const override { throw std::logic_error("Unexpected read"); }
    std::vector<StatusEntry> answerable(int64_t) const override { throw std::logic_error("Unexpected read"); }
    std::vector<Certificate> snapshot() const override { throw std::logic_error("Unexpected read"); }
    bool readForSync(uint64_t, Certificate &) const override { throw std::logic_error("Unexpected read"); }
    bool peerStatus(uint64_t, bool &, int &) const override { throw std::logic_error("Unexpected read"); }
    bool writePeer(const Certificate &, bool) override { throw std::logic_error("Unexpected write"); }
};

void testCallerBoundary() {
    testDiag("The listing accepts a provider without a database connection");
    ListingStorage provider;
    const auto rows = cms::cert::queryCertList(&provider, CertListView::All, "01234567", false, 0);
    testEq(provider.visits, unsigned(1));
    testEq(rows.size(), size_t(1));
    testEq(rows.front().cert_id, getCertId("01234567", 42));
    testEq(rows.front().subject, std::string("CN=storage test,OU=staff,OU=controls,O=laboratory,C=US"));
    testEq(rows.front().type, std::string("CLIENT"));
    testEq(rows.front().request_id, std::string{});
    testEq(cms::cert::queryCertList(&provider, CertListView::All, "01234567", true, 0).front().request_id,
           std::string("private request"));
    const auto excluded = CertFilter::parse("name:other", 1000);
    testOk1(cms::cert::queryCertList(&provider, CertListView::All, "01234567", false, 0, &excluded).empty());
    const auto matching = CertFilter::parse("unit:/^cont/ and type:CLIENT", 1000);
    testEq(cms::cert::queryCertList(&provider, CertListView::All, "01234567", false, 0, &matching).size(), size_t(1));
    const auto before = provider.visits;
    const auto other_issuer = CertFilter::parse("issuer:ffffffff", 1000);
    testOk1(cms::cert::queryCertList(&provider, CertListView::All, "01234567", false, 0, &other_issuer).empty());
    testEq(provider.visits, before);
}

}  // namespace

MAIN(testcertstorage) {
    testPlan(0);
    try {
        testDefaultAndPersistence();
        testDuplicatesAndConditions();
        testApprovalAndRenewal();
        testRollbackAndErrors();
        testUnavailableTables();
        testMigration();
        testMonitorSelection();
        testListingsAndPeerRecords();
        testConcurrentCreation();
        testAdmissionPolicy();
        testCreationOutcomes();
        testIndependentConnections();
        testIndependentProcesses();
        testCallerBoundary();
    } catch (const std::exception &error) {
        testFail("Unhandled storage test error: %s", error.what());
    }
    return testDone();
}
