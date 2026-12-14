/**
 * Copyright - See the COPYRIGHT that is included with this distribution.
 * pvxs is distributed subject to a Software License Agreement found
 * in file LICENSE that is included with this distribution.
 */

#include <atomic>
#include <cstdio>
#include <limits>
#include <stdexcept>
#include <thread>

#include <epicsUnitTest.h>
#include <testMain.h>

#include <openssl/rand.h>
#include <sqlite3.h>
#include <pvxs/unittest.h>

#include "certfilter.h"
#include "certlist.h"
#include "certstatus.h"
#include "certsubjectunits.h"
#include "sqliteschema.h"
#include "sqlitestorage.h"
#include "sqlitestmt.h"

using namespace pvxs;
using namespace cms::cert;
using namespace cms::storage;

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
    explicit NativeDatabase(bool initialize = true) {
        if (sqlite3_open(":memory:", &database) != SQLITE_OK) throw std::runtime_error("Cannot open fixture");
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

Certificate certificate(uint64_t serial = 1) {
    Certificate record;
    record.serial = serial;
    record.cn = "storage test";
    record.o = "laboratory";
    record.units = {"staff", "controls"};
    record.ou = "staff";
    record.c = "US";
    record.skid = "0123456789abcdef";
    record.approved = 1;
    record.not_before = 100;
    record.not_after = 2000;
    record.renew_by = 1800;
    record.status = VALID;
    record.status_date = 100;
    record.created_date = 100;
    record.key_usage = "Digital Signature";
    record.extended_key_usage = "TLS Web Client Authentication";
    return record;
}

const std::vector<int> active{VALID, PENDING_APPROVAL, PENDING_RENEWAL, PENDING};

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
    provider->create(record, false, active);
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
    provider.create(first, false, active);
    auto second = certificate(2);
    testOk1(refuses([&] { provider.create(second, false, active); }));
    testOk1(!provider.status(2).recorded);
    second.units = {"controls", "staff"};
    second.ou = second.units.front();
    provider.create(second, false, active);
    testOk1(provider.status(2).recorded);
    auto third = certificate(3);
    provider.create(third, true, active);
    testOk1(provider.status(3).recorded);
    testEq(number(fixture.database, "SELECT COUNT(*) FROM cert_subject_units"), int64_t(6));
    testOk1(refuses([&] { provider.create(first, true, active); }));
    testEq(number(fixture.database, "SELECT COUNT(*) FROM certs"), int64_t(3));
    testEq(number(fixture.database, "SELECT COUNT(*) FROM cert_subject_units"), int64_t(6));

    provider.updateStatus(1, REVOKED, 0, 200, {VALID});
    provider.updateStatus(3, REVOKED, 0, 200, {VALID});
    testOk1(!refuses([&] { provider.checkDuplicates(first, active); }));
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
    fixture.provider->create(record, false, active);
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
    testOk1(refuses([&] { fixture.provider->create(record, false, active); }));
    testEq(number(fixture.database, "SELECT COUNT(*) FROM certs"), int64_t(0));
    testEq(number(fixture.database, "SELECT COUNT(*) FROM cert_subject_units"), int64_t(0));
    testOk1(sqlite3_get_autocommit(fixture.database));
    testOk1(sqlite3_next_stmt(fixture.database, nullptr) == nullptr);
    execute(fixture.database, "DROP TRIGGER reject_unit");
    sqlite3_commit_hook(fixture.database, [](void *) { return 1; }, nullptr);
    testOk1(refuses([&] { fixture.provider->create(record, false, active); }));
    testEq(number(fixture.database, "SELECT COUNT(*) FROM certs"), int64_t(0));
    testEq(number(fixture.database, "SELECT COUNT(*) FROM cert_subject_units"), int64_t(0));
    testOk1(sqlite3_get_autocommit(fixture.database));
    sqlite3_commit_hook(fixture.database, nullptr, nullptr);
    fixture.provider->create(record, false, active);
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
    testOk1(refuses([&] { provider.checkDuplicates(record, active); }));
    testOk1(refuses([&] { provider.create(record, false, active); }));
    testOk1(sqlite3_get_autocommit(fixture.database));
    testOk1(refuses([&] { provider.create(record, true, {}, true); }));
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
        fixture.provider->create(record, false, active);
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
    fixture.provider->create(record, false, active);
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
    fixture.provider->create(first, true, active);
    auto second = certificate(2);
    second.cn = "newer";
    second.status = PENDING_APPROVAL;
    second.created_date = 200;
    fixture.provider->create(second, true, active);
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
            fixture.provider->create(certificate(serial), false, active);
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

class ListingStorage final : public CertificateStorage {
public:
    mutable unsigned visits{0};
    RecordedStatus status(uint64_t) const override { return {}; }
    Validity validity(uint64_t) const override { throw std::logic_error("Unexpected read"); }
    std::string skid(uint64_t) const override { throw std::logic_error("Unexpected read"); }
    std::string commonName(uint64_t) const override { throw std::logic_error("Unexpected read"); }
    bool nodeRevoked(const std::string &) const override { throw std::logic_error("Unexpected read"); }
    bool previouslyApproved(const Subject &) const override { throw std::logic_error("Unexpected read"); }
    void checkDuplicates(const Subject &, const std::vector<int> &) const override { throw std::logic_error("Unexpected read"); }
    void create(const Certificate &, bool, const std::vector<int> &, bool) override { throw std::logic_error("Unexpected write"); }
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
        testCallerBoundary();
    } catch (const std::exception &error) {
        testFail("Unhandled storage test error: %s", error.what());
    }
    return testDone();
}
