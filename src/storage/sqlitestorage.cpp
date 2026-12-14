/**
 * Copyright - See the COPYRIGHT that is included with this distribution.
 * pvxs is distributed subject to a Software License Agreement found
 * in file LICENSE that is included with this distribution.
 */

#include "sqlitestorage.h"

#include <cstring>
#include <iostream>
#include <mutex>
#include <set>
#include <stdexcept>

#include <sqlite3.h>
#include <pvxs/log.h>

#include "certdate.h"
#include "certfilter.h"
#include "certstatus.h"
#include "certsubjectunits.h"
#include "ownedptr.h"
#include "sqlitefilter.h"
#include "sqlitehardening.h"
#include "sqliteschema.h"
#include "sqlitestmt.h"

DEFINE_LOGGER(storage_log, "cms.certs.cms");
DEFINE_LOGGER(storage_monitor_log, "cms");

namespace cms {
namespace storage {

namespace {

using cms::cert::PENDING_APPROVAL;
using cms::cert::REVOKED;
using cms::cert::SqliteStmt;
using cms::cert::applySqliteHardening;
using cms::cert::getOrganizationalUnitsClause;
using cms::cert::bindOrganizationalUnitsClause;
using cms::cert::storeSubjectUnits;
using cms::cert::timeNow;
using cms::detail::SB;
using Lock = std::lock_guard<std::recursive_mutex>;

int64_t signedSerial(const uint64_t serial) {
    int64_t value;
    std::memcpy(&value, &serial, sizeof(value));
    return value;
}

uint64_t unsignedSerial(const int64_t serial) {
    uint64_t value;
    std::memcpy(&value, &serial, sizeof(value));
    return value;
}

std::string text(sqlite3_stmt *statement, const int column) {
    const auto value = sqlite3_column_text(statement, column);
    return value ? reinterpret_cast<const char *>(value) : "";
}

void bindText(sqlite3_stmt *statement, const char *name, const std::string &value) {
    sqlite3_bind_text(statement, sqlite3_bind_parameter_index(statement, name),
                      value.c_str(), -1, SQLITE_TRANSIENT);
}

void bindNumber(sqlite3_stmt *statement, const char *name, const int64_t value) {
    sqlite3_bind_int64(statement, sqlite3_bind_parameter_index(statement, name), value);
}

std::string statesClause(const std::vector<int> &states) {
    if (states.empty()) return {};
    std::string clause{" AND status IN ("};
    for (size_t i = 0; i < states.size(); ++i) {
        if (i) clause += ", ";
        clause += ":status" + std::to_string(i);
    }
    return clause + ")";
}

void bindStates(sqlite3_stmt *statement, const std::vector<int> &states, const int64_t now) {
    sqlite3_bind_int(statement, sqlite3_bind_parameter_index(statement, ":now"), static_cast<int>(now));
    for (size_t i = 0; i < states.size(); ++i) {
        sqlite3_bind_int(statement,
                         sqlite3_bind_parameter_index(statement, (":status" + std::to_string(i)).c_str()),
                         states[i]);
    }
}

void bindSubject(sqlite3_stmt *statement, const Subject &subject) {
    bindText(statement, ":CN", subject.cn);
    bindText(statement, ":O", subject.o);
    bindText(statement, ":C", subject.c);
    bindOrganizationalUnitsClause(statement, subject.units);
}

class Transaction {
public:
    explicit Transaction(sqlite3 *database) : database_(database) {
        if (sqlite3_exec(database_, "BEGIN IMMEDIATE", nullptr, nullptr, nullptr) != SQLITE_OK)
            throw std::runtime_error(SB() << "Failed to begin a database transaction: " << sqlite3_errmsg(database_));
    }
    ~Transaction() {
        if (!committed_ && !rolled_back_) rollback();
    }
    Transaction(const Transaction &) = delete;
    Transaction &operator=(const Transaction &) = delete;
    void commit() {
        commit_attempted_ = true;
        if (sqlite3_exec(database_, "COMMIT", nullptr, nullptr, nullptr) != SQLITE_OK)
            throw std::runtime_error(SB() << "Failed to commit a database transaction: " << sqlite3_errmsg(database_));
        committed_ = true;
    }
    bool rollback() noexcept {
        if (committed_) return false;
        if (rolled_back_) return true;
        if (sqlite3_get_autocommit(database_)) {
            rolled_back_ = !commit_attempted_;
        } else {
            rolled_back_ = sqlite3_exec(database_, "ROLLBACK", nullptr, nullptr, nullptr) == SQLITE_OK
                           && sqlite3_get_autocommit(database_);
        }
        return rolled_back_;
    }
private:
    sqlite3 *database_;
    bool committed_{false};
    bool commit_attempted_{false}, rolled_back_{false};
};

Certificate syncRecord(sqlite3_stmt *statement) {
    Certificate record;
    record.serial = unsignedSerial(sqlite3_column_int64(statement, 0));
    record.skid = text(statement, 1);
    record.cn = text(statement, 2);
    record.o = text(statement, 3);
    record.ou = text(statement, 4);
    record.c = text(statement, 5);
    record.approved = sqlite3_column_int(statement, 6);
    record.not_before = sqlite3_column_int64(statement, 7);
    record.not_after = sqlite3_column_int64(statement, 8);
    record.renew_by = sqlite3_column_int64(statement, 9);
    record.renewal_due = sqlite3_column_int(statement, 10);
    record.status = sqlite3_column_int(statement, 11);
    record.status_date = sqlite3_column_int64(statement, 12);
    return record;
}

class SqliteStorage final : public CertificateStorage {
public:
    explicit SqliteStorage(const std::string &filename) {
        log_debug_printf(storage_log, "Attempting to open certificate database file: %s\n", filename.c_str());
        sqlite3 *opened = nullptr;
        const auto result = sqlite3_open(filename.c_str(), &opened);
        owned_.reset(opened);
        if (result != SQLITE_OK)
            throw std::runtime_error(SB() << "Can't open certs db file for writing: " << sqlite3_errmsg(owned_.get()));
        database_ = owned_.get();
        log_debug_printf(storage_log, "Opened certificate database file: %s\n", filename.c_str());
        initialize(filename);
    }
    explicit SqliteStorage(sqlite3 *database) : database_(database) {
        if (!database_) throw std::invalid_argument("No certificate database");
    }

    RecordedStatus status(const uint64_t serial) const override {
        Lock lock(mutex_);
        SqliteStmt statement;
        if (sqlite3_prepare_v2(database_, SQL_GET_CERT_STATUS, -1, statement.acquire(), nullptr) != SQLITE_OK)
            throw std::logic_error(SB() << "failed to prepare sqlite statement: " << sqlite3_errmsg(database_));
        bindNumber(statement, ":serial", signedSerial(serial));
        RecordedStatus result;
        if (sqlite3_step(statement) == SQLITE_ROW) {
            result.recorded = true;
            result.status = sqlite3_column_int(statement, 0);
            result.status_date = sqlite3_column_int64(statement, 1);
            result.renew_by = sqlite3_column_int64(statement, 2);
        }
        return result;
    }

    Validity validity(const uint64_t serial) const override {
        Lock lock(mutex_);
        SqliteStmt statement;
        if (sqlite3_prepare_v2(database_, SQL_CERT_VALIDITY, -1, statement.acquire(), nullptr) != SQLITE_OK)
            throw std::logic_error(SB() << "failed to prepare sqlite statement: " << sqlite3_errmsg(database_));
        bindNumber(statement, ":serial", signedSerial(serial));
        Validity result;
        if (sqlite3_step(statement) == SQLITE_ROW) {
            result.not_before = sqlite3_column_int64(statement, 0);
            result.not_after = sqlite3_column_int64(statement, 1);
            result.renew_by = sqlite3_column_int64(statement, 2);
        }
        return result;
    }

    std::string skid(const uint64_t serial) const override {
        return stringField(SQL_CERT_SKID_BY_SERIAL, serial);
    }
    std::string commonName(const uint64_t serial) const override {
        return stringField(SQL_CERT_CN_BY_SERIAL, serial);
    }

    bool nodeRevoked(const std::string &node_id) const override {
        Lock lock(mutex_);
        SqliteStmt statement;
        if (sqlite3_prepare_v2(database_, SQL_CERT_IS_NODE_REVOKED, -1, statement.acquire(), nullptr) != SQLITE_OK)
            return false;
        bindText(statement, ":skid_prefix", node_id + "%");
        sqlite3_bind_int(statement, sqlite3_bind_parameter_index(statement, ":revoked"), REVOKED);
        return sqlite3_step(statement) == SQLITE_ROW;
    }

    bool previouslyApproved(const Subject &subject) const override {
        Lock lock(mutex_);
        SqliteStmt statement;
        const auto sql = std::string(SQL_PRIOR_APPROVAL_STATUS)
                         + getOrganizationalUnitsClause(subject.units) + SQL_PRIOR_APPROVAL_STATUS_TAIL;
        if (sqlite3_prepare_v2(database_, sql.c_str(), -1, statement.acquire(), nullptr) != SQLITE_OK)
            throw std::runtime_error("Failed to prepare statement");
        bindSubject(statement, subject);
        return sqlite3_step(statement) == SQLITE_ROW && sqlite3_column_int(statement, 0) == 1;
    }

    void create(const Certificate &record, const CreationAdmission &admission, const bool loaded) override {
        Lock lock(mutex_);
        bool started = false;
        try {
            Transaction transaction(database_);
            started = true;
            auto failure = CreationFailure::StorageFailure;
            try {
                if (!admission.allowsSubjectOverlap() && matchingSubject(record, admission.blockingStates())) {
                    failure = CreationFailure::SubjectRejected;
                    throw std::runtime_error(SB() << "Duplicate Certificate Subject: cn=" << record.cn
                                                  << ", o=" << record.o
                                                  << ", ou=" << cms::cert::joinOrganizationalUnits(record.units)
                                                  << ", c=" << record.c);
                }
                SqliteStmt statement;
                if (sqlite3_prepare_v2(database_, SQL_CREATE_CERT, -1, statement.acquire(), nullptr) != SQLITE_OK)
                    throw std::runtime_error(SB() << (loaded ? "Failed to prepare insert for loaded certificate: "
                                                             : "Failed to create certificate: ") << sqlite3_errmsg(database_));
                bindCertificate(statement, record);
                bindNumber(statement, ":created_date", record.created_date);
                bindText(statement, ":key_usage", record.key_usage);
                bindText(statement, ":extended_key_usage", record.extended_key_usage);
                const auto result = sqlite3_step(statement);
                const auto native_error = sqlite3_extended_errcode(database_);
                statement.reset();
                if (result != SQLITE_OK && result != SQLITE_DONE) {
                    if (native_error == SQLITE_CONSTRAINT_PRIMARYKEY || native_error == SQLITE_CONSTRAINT_ROWID)
                        failure = CreationFailure::SerialConflict;
                    throw std::runtime_error(SB() << (loaded ? "Failed to insert loaded certificate into DB: "
                                                             : "Failed to create certificate: ") << sqlite3_errmsg(database_));
                }
                storeSubjectUnits(database_, signedSerial(record.serial), record.units);
                transaction.commit();
            } catch (const std::exception &error) {
                const auto outcome = transaction.rollback() ? CreationOutcome::NotCommitted : CreationOutcome::Unconfirmed;
                throw CreationError(failure, outcome, error.what());
            }
        } catch (const CreationError &) {
            throw;
        } catch (const std::exception &error) {
            throw CreationError(CreationFailure::StorageFailure,
                                started ? CreationOutcome::Unconfirmed : CreationOutcome::NotCommitted, error.what());
        }
    }

    bool findRenewal(const Subject &subject, const uint64_t excluded_serial,
                     const std::vector<int> &states, Certificate &record) const override {
        Lock lock(mutex_);
        SqliteStmt statement;
        const auto sql = std::string(SQL_GET_RENEWED_CERT)
                         + getOrganizationalUnitsClause(subject.units) + SQL_GET_RENEWED_CERT_TAIL;
        if (sqlite3_prepare_v2(database_, sql.c_str(), -1, statement.acquire(), nullptr) != SQLITE_OK)
            return false;
        bindSubject(statement, subject);
        bindNumber(statement, ":serial", signedSerial(excluded_serial));
        bindStates(statement, states, timeNow());
        if (sqlite3_step(statement) != SQLITE_ROW) return false;
        record.serial = unsignedSerial(sqlite3_column_int64(statement, 0));
        record.not_after = sqlite3_column_int64(statement, 1);
        record.renew_by = sqlite3_column_int64(statement, 2);
        record.status = sqlite3_column_int(statement, 3);
        return true;
    }

    void updateStatus(const uint64_t serial, const int state, const int approval, const int64_t now,
                      const std::vector<int> &allowed_states) override {
        Lock lock(mutex_);
        SqliteStmt statement;
        const auto sql = std::string(approval == -1 ? SQL_CERT_SET_STATUS : SQL_CERT_SET_STATUS_W_APPROVAL)
                         + statesClause(allowed_states);
        auto result = sqlite3_prepare_v2(database_, sql.c_str(), -1, statement.acquire(), nullptr);
        if (result == SQLITE_OK) {
            sqlite3_bind_int(statement, sqlite3_bind_parameter_index(statement, ":status"), state);
            if (approval >= 0)
                sqlite3_bind_int(statement, sqlite3_bind_parameter_index(statement, ":approved"), approval);
            bindNumber(statement, ":status_date", now);
            bindNumber(statement, ":serial", signedSerial(serial));
            bindStates(statement, allowed_states, now);
            result = sqlite3_step(statement);
        }
        statement.reset();
        checkUpdate(result, "Invalid state transition or invalid serial number");
    }

    void renew(const uint64_t serial, const int state, const int64_t renew_by, const int64_t now) override {
        Lock lock(mutex_);
        SqliteStmt statement;
        const bool flag_only = renew_by == 0;
        auto result = sqlite3_prepare_v2(database_, flag_only ? SQL_FLAG_RENEW_CERTS : SQL_RENEW_CERTS,
                                        -1, statement.acquire(), nullptr);
        if (result == SQLITE_OK) {
            bindNumber(statement, ":status_date", now);
            if (!flag_only) {
                sqlite3_bind_int(statement, sqlite3_bind_parameter_index(statement, ":status"), state);
                bindNumber(statement, ":renew_by", renew_by);
            }
            bindNumber(statement, ":serial", signedSerial(serial));
            result = sqlite3_step(statement);
        }
        statement.reset();
        checkUpdate(result, "Invalid serial number");
    }

    void touch(const uint64_t serial, const int64_t now) override {
        Lock lock(mutex_);
        SqliteStmt statement;
        auto result = sqlite3_prepare_v2(database_, SQL_TOUCH_CERT_STATUS, -1, statement.acquire(), nullptr);
        if (result == SQLITE_OK) {
            bindNumber(statement, ":status_date", now);
            bindNumber(statement, ":serial", signedSerial(serial));
            result = sqlite3_step(statement);
        }
        statement.reset();
        checkUpdate(result, "Invalid serial number");
    }

    std::string requestId(const uint64_t serial) const override {
        Lock lock(mutex_);
        SqliteStmt statement;
        prepare(statement, SQL_REQUEST_ID_BY_SERIAL, "Failed to read the certificate request identifier: ");
        bindNumber(statement, ":serial", signedSerial(serial));
        return sqlite3_step(statement) == SQLITE_ROW ? text(statement, 0) : std::string{};
    }

    void storeRequestId(const uint64_t serial, const std::string &request_id,
                        const std::string &key_digest, const int64_t created) override {
        Lock lock(mutex_);
        SqliteStmt statement;
        prepare(statement, SQL_CREATE_REQUEST_ID, "Failed to record the certificate request identifier: ");
        bindNumber(statement, ":serial", signedSerial(serial));
        bindText(statement, ":request_id", request_id);
        bindText(statement, ":pub_key_digest", key_digest);
        bindNumber(statement, ":created", created);
        const auto result = sqlite3_step(statement);
        statement.reset();
        if (result != SQLITE_DONE)
            throw std::runtime_error(SB() << "Failed to record the certificate request identifier: "
                                          << sqlite3_errmsg(database_));
    }

    void list(const ListView view, const int64_t now, const int64_t expiry_window,
              const cert::CertFilter *filter,
              const std::function<bool(const Certificate &)> &visit) const override {
        Lock lock(mutex_);
        std::string sql(SQL_LIST_CERTS_COLUMNS);
        switch (view) {
            case ListView::PendingApproval: sql += "WHERE c.status = :pending_approval "; break;
            case ListView::Expiring: sql += "WHERE c.not_after >= :now AND c.not_after <= :window_end "; break;
            default: break;
        }
        const auto compiled = filter ? compileSqliteFilter(*filter) : SqliteFilter{};
        if (!compiled.condition.empty() && compiled.condition != "1")
            sql += (view == ListView::All ? "WHERE " : "AND ") + compiled.condition + " ";
        sql += SQL_LIST_CERTS_ORDER;
        SqliteStmt statement;
        prepare(statement, sql.c_str(), "Failed to prepare the certificate listing: ");
        if (view == ListView::PendingApproval)
            sqlite3_bind_int(statement, sqlite3_bind_parameter_index(statement, ":pending_approval"), PENDING_APPROVAL);
        else if (view == ListView::Expiring) {
            bindNumber(statement, ":now", now);
            bindNumber(statement, ":window_end", now + expiry_window);
        }
        if (filter) {
            int position = sqlite3_bind_parameter_count(statement) - static_cast<int>(compiled.bindings.size());
            for (const auto &value : compiled.bindings) {
                ++position;
                if (value.kind == cert::FilterValueKind::Text || value.kind == cert::FilterValueKind::Regex)
                    sqlite3_bind_text(statement, position, value.text.c_str(), -1, SQLITE_TRANSIENT);
                else
                    sqlite3_bind_int64(statement, position, value.number);
            }
        }
        SqliteStmt units;
        prepare(units, SQL_GET_SUBJECT_UNITS, "Failed to prepare the organizational unit read: ");
        while (sqlite3_step(statement) == SQLITE_ROW) {
            Certificate record;
            record.serial = unsignedSerial(sqlite3_column_int64(statement, 0));
            record.cn = text(statement, 1);
            record.o = text(statement, 2);
            record.ou = text(statement, 3);
            record.c = text(statement, 4);
            record.status = sqlite3_column_int(statement, 5);
            record.status_date = sqlite3_column_int64(statement, 6);
            record.not_before = sqlite3_column_int64(statement, 7);
            record.not_after = sqlite3_column_int64(statement, 8);
            record.renew_by = sqlite3_column_int64(statement, 9);
            record.created_date = sqlite3_column_int64(statement, 10);
            record.key_usage = text(statement, 11);
            record.extended_key_usage = text(statement, 12);
            record.request_id = text(statement, 13);
            sqlite3_reset(units);
            sqlite3_clear_bindings(units);
            bindNumber(units, ":serial", signedSerial(record.serial));
            while (sqlite3_step(units) == SQLITE_ROW) record.units.push_back(text(units, 0));
            if (!visit(record)) break;
        }
    }

    bool next(const MonitorSelection selection, const int64_t now, const std::vector<int> &states,
              StatusEntry &entry, const int64_t status_validity, const std::string &full_skid) const override {
        Lock lock(mutex_);
        std::string sql;
        switch (selection) {
            case MonitorSelection::BecomingValid: sql = SQL_CERT_TO_VALID; break;
            case MonitorSelection::Expiring:
                sql = full_skid.empty() ? SQL_CERT_TO_EXPIRED : SQL_CERT_TO_EXPIRED_WITH_FULL_SKID;
                break;
            case MonitorSelection::RenewalDue: sql = SQL_CERT_TO_PENDING_RENEWAL; break;
            case MonitorSelection::RenewalHint: sql = SQL_CERT_NEARING_RENEWAL; break;
            case MonitorSelection::StatusRefresh: sql = SQL_CERT_STATUS_NEARLY_INVALID; break;
        }
        sql += statesClause(states);
        SqliteStmt statement;
        if (sqlite3_prepare_v2(database_, sql.c_str(), -1, statement.acquire(), nullptr) != SQLITE_OK) {
            log_err_printf(storage_monitor_log, "PVACMS Certificate Monitor Error: %s\n", sqlite3_errmsg(database_));
            return false;
        }
        bindStates(statement, states, now);
        if (!full_skid.empty()) bindText(statement, ":skid", full_skid);
        if (selection == MonitorSelection::StatusRefresh)
            bindNumber(statement, ":status_validity", status_validity);
        if (sqlite3_step(statement) != SQLITE_ROW) return false;
        entry.serial = unsignedSerial(sqlite3_column_int64(statement, 0));
        entry.status = selection == MonitorSelection::StatusRefresh ? sqlite3_column_int(statement, 1) : 0;
        return true;
    }

    std::vector<StatusEntry> answerable(const int64_t now) const override {
        Lock lock(mutex_);
        SqliteStmt statement;
        if (sqlite3_prepare_v2(database_, SQL_CERT_CURRENTLY_ANSWERABLE, -1, statement.acquire(), nullptr) != SQLITE_OK) {
            log_err_printf(storage_monitor_log, "PVACMS Certificate Monitor Error: %s\n", sqlite3_errmsg(database_));
            return {};
        }
        bindNumber(statement, ":now", now);
        std::vector<StatusEntry> result;
        while (sqlite3_step(statement) == SQLITE_ROW) {
            StatusEntry entry;
            entry.serial = unsignedSerial(sqlite3_column_int64(statement, 0));
            entry.status = sqlite3_column_int(statement, 1);
            result.push_back(entry);
        }
        return result;
    }

    std::vector<Certificate> snapshot() const override {
        Lock lock(mutex_);
        SqliteStmt statement;
        prepare(statement, SQL_SYNC_SELECT_ALL_CERTS, "Failed to query certs: ");
        std::vector<Certificate> result;
        while (sqlite3_step(statement) == SQLITE_ROW) result.push_back(syncRecord(statement));
        return result;
    }

    bool readForSync(const uint64_t serial, Certificate &record) const override {
        Lock lock(mutex_);
        SqliteStmt statement;
        if (sqlite3_prepare_v2(database_, SQL_SYNC_SELECT_CERT_BY_SERIAL, -1, statement.acquire(), nullptr) != SQLITE_OK) {
            throw std::runtime_error(SB() << "Failed to query cert " << signedSerial(serial)
                                          << ": " << sqlite3_errmsg(database_));
        }
        sqlite3_bind_int64(statement, 1, signedSerial(serial));
        if (sqlite3_step(statement) != SQLITE_ROW) return false;
        record = syncRecord(statement);
        return true;
    }

    bool peerStatus(const uint64_t serial, bool &found, int &state) const override {
        Lock lock(mutex_);
        SqliteStmt statement;
        if (sqlite3_prepare_v2(database_, SQL_SYNC_CHECK_CERT_STATUS, -1, statement.acquire(), nullptr) != SQLITE_OK)
            return false;
        bindNumber(statement, ":serial", signedSerial(serial));
        found = sqlite3_step(statement) == SQLITE_ROW;
        if (found) state = sqlite3_column_int(statement, 0);
        return true;
    }

    bool writePeer(const Certificate &record, const bool exists) override {
        Lock lock(mutex_);
        SqliteStmt statement;
        if (sqlite3_prepare_v2(database_, exists ? SQL_SYNC_UPDATE_CERT : SQL_SYNC_INSERT_CERT,
                               -1, statement.acquire(), nullptr) != SQLITE_OK)
            return false;
        bindCertificate(statement, record);
        sqlite3_step(statement);
        return true;
    }

private:
    bool matchingSubject(const Subject &subject, const std::vector<int> &states) const {
        SqliteStmt statement;
        const auto sql = std::string(SQL_DUPS_SUBJECT)
                         + getOrganizationalUnitsClause(subject.units) + statesClause(states);
        if (sqlite3_prepare_v2(database_, sql.c_str(), -1, statement.acquire(), nullptr) != SQLITE_OK)
            throw std::runtime_error("Failed to prepare statement");
        bindSubject(statement, subject);
        bindStates(statement, states, timeNow());
        if (sqlite3_step(statement) != SQLITE_ROW)
            throw std::runtime_error(SB() << "Failed to check certificate subject: " << sqlite3_errmsg(database_));
        return sqlite3_column_int(statement, 0) > 0;
    }

    struct CloseDatabase {
        void operator()(sqlite3 *database) const {
            if (database) sqlite3_close(database);
        }
    };
    std::unique_ptr<sqlite3, CloseDatabase> owned_;
    sqlite3 *database_{nullptr};
    mutable std::recursive_mutex mutex_;

    void prepare(SqliteStmt &statement, const char *sql, const char *message) const {
        if (sqlite3_prepare_v2(database_, sql, -1, statement.acquire(), nullptr) != SQLITE_OK)
            throw std::runtime_error(SB() << message << sqlite3_errmsg(database_));
    }

    std::string stringField(const char *sql, const uint64_t serial) const {
        Lock lock(mutex_);
        SqliteStmt statement;
        if (sqlite3_prepare_v2(database_, sql, -1, statement.acquire(), nullptr) != SQLITE_OK) return {};
        bindNumber(statement, ":serial", signedSerial(serial));
        return sqlite3_step(statement) == SQLITE_ROW ? text(statement, 0) : std::string{};
    }

    void checkUpdate(const int result, const char *not_applied) const {
        if (result != SQLITE_DONE)
            throw std::runtime_error(SB() << "Failed to set cert status: " << sqlite3_errmsg(database_));
        if (sqlite3_changes(database_) == 0) throw std::runtime_error(not_applied);
    }

    void bindCertificate(sqlite3_stmt *statement, const Certificate &record) const {
        bindNumber(statement, ":serial", signedSerial(record.serial));
        bindText(statement, ":skid", record.skid);
        bindText(statement, ":CN", record.cn);
        bindText(statement, ":O", record.o);
        bindText(statement, ":OU", record.ou);
        bindText(statement, ":C", record.c);
        sqlite3_bind_int(statement, sqlite3_bind_parameter_index(statement, ":approved"), record.approved);
        bindNumber(statement, ":not_before", record.not_before);
        bindNumber(statement, ":not_after", record.not_after);
        bindNumber(statement, ":renew_by", record.renew_by);
        const auto renewal_due_parameter = sqlite3_bind_parameter_index(statement, ":renewal_due");
        if (renewal_due_parameter) sqlite3_bind_int(statement, renewal_due_parameter, record.renewal_due);
        sqlite3_bind_int(statement, sqlite3_bind_parameter_index(statement, ":status"), record.status);
        bindNumber(statement, ":status_date", record.status_date);
    }

    void initialize(const std::string &filename) {
        applySqliteHardening(database_);
        SqliteStmt statement;
        prepare(statement, SQL_CHECK_EXISTS_DB_FILE, "Failed to check if certs db exists: ");
        const bool exists = sqlite3_step(statement) == SQLITE_ROW;
        statement.reset();
        if (!exists) {
            const auto result = sqlite3_exec(database_, SQL_CREATE_DB_FILE, nullptr, nullptr, nullptr);
            if (result != SQLITE_OK && result != SQLITE_DONE)
                throw std::runtime_error(SB() << "Can't initialize certs db file: " << sqlite3_errmsg(database_));
            std::cout << "Certificate DB created  : " << filename << std::endl;
        }
        execute(SQL_CREATE_REQUEST_ID_TABLE, "Failed to create the certificate request identifier table: ");
        execute(SQL_CREATE_SUBJECT_UNITS_TABLE, "Failed to create the certificate organizational unit table: ");
        std::set<std::string> columns;
        prepare(statement, SQL_CERTS_TABLE_COLUMNS, "Failed to read the certs table columns: ");
        while (sqlite3_step(statement) == SQLITE_ROW) columns.insert(text(statement, 1));
        statement.reset();
        const std::vector<std::pair<const char *, const char *>> additions{
            {"created_date", SQL_ADD_CREATED_DATE},
            {"key_usage", SQL_ADD_KEY_USAGE},
            {"extended_key_usage", SQL_ADD_EXTENDED_KEY_USAGE},
        };
        for (const auto &column : additions) {
            if (columns.count(column.first)) continue;
            log_debug_printf(storage_log, "Adding certs column: %s\n", column.first);
            execute(column.second, (std::string("Failed to add the ") + column.first + " column: ").c_str());
        }
        execute(SQL_BACKFILL_CREATED_DATE, "Failed to fill in the creation time on existing rows: ");
        log_debug_printf(storage_log, "Certs database exists: %s\n", "certs");
    }

    void execute(const char *sql, const char *message) const {
        if (sqlite3_exec(database_, sql, nullptr, nullptr, nullptr) != SQLITE_OK)
            throw std::runtime_error(SB() << message << sqlite3_errmsg(database_));
    }
};

}  // namespace

StoragePtr openCertificateStorage(const std::string &filename) {
    return StoragePtr(new SqliteStorage(filename));
}

StoragePtr borrowSqliteStorage(sqlite3 *database) {
    return StoragePtr(new SqliteStorage(database));
}

}  // namespace storage
}  // namespace cms
