/**
 * Copyright - See the COPYRIGHT that is included with this distribution.
 * pvxs is distributed subject to a Software License Agreement found
 * in file LICENSE that is included with this distribution.
 */

#ifndef CMS_CERTSTORAGE_H
#define CMS_CERTSTORAGE_H

#include <cstdint>
#include <functional>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

namespace cms {
namespace cert {
class CertFilter;
}
namespace storage {

struct Subject {
    std::string cn, o, c;
    std::vector<std::string> units;
};

struct Certificate : Subject {
    uint64_t serial{0};
    std::string skid, ou;
    int approved{0};
    int64_t not_before{0}, not_after{0}, renew_by{0};
    int renewal_due{0};
    int status{0};
    int64_t status_date{0}, created_date{0};
    std::string key_usage, extended_key_usage, request_id;
};

struct RecordedStatus {
    bool recorded{false};
    int status{0};
    int64_t status_date{0}, renew_by{0};
};

struct Validity {
    int64_t not_before{0}, not_after{0}, renew_by{0};
};

struct StatusEntry {
    uint64_t serial{0};
    int status{0};
};

enum class ListView { All, PendingApproval, Expiring };
enum class MonitorSelection { BecomingValid, Expiring, RenewalDue, RenewalHint, StatusRefresh };

/** Carries the subject condition selected by certificate or authentication logic. */
class CreationAdmission {
public:
    static CreationAdmission allowSubjectOverlap() { return CreationAdmission(true, {}); }
    /** An empty state list checks every stored state. */
    static CreationAdmission rejectMatchingSubjectIn(const std::vector<int> &states) {
        return CreationAdmission(false, states);
    }
    bool allowsSubjectOverlap() const { return allow_overlap_; }
    const std::vector<int> &blockingStates() const { return states_; }

private:
    CreationAdmission(bool allow_overlap, const std::vector<int> &states)
        : allow_overlap_(allow_overlap), states_(states) {}
    bool allow_overlap_;
    std::vector<int> states_;
};

enum class CreationFailure { SubjectRejected, SerialConflict, StorageFailure };
enum class CreationOutcome { NotCommitted, Unconfirmed };

/** Reports creation failure without claiming an unconfirmed transaction was rolled back. */
class CreationError final : public std::runtime_error {
public:
    CreationError(CreationFailure failure, CreationOutcome outcome, const std::string &message)
        : std::runtime_error(message), failure_(failure), outcome_(outcome) {}
    CreationFailure failure() const { return failure_; }
    CreationOutcome outcome() const { return outcome_; }

private:
    CreationFailure failure_;
    CreationOutcome outcome_;
};

/** Certificate persistence without database handles, statements, signing keys, or network messages. */
class CertificateStorage {
public:
    virtual ~CertificateStorage() = default;

    virtual RecordedStatus status(uint64_t serial) const = 0;
    virtual Validity validity(uint64_t serial) const = 0;
    virtual std::string skid(uint64_t serial) const = 0;
    virtual std::string commonName(uint64_t serial) const = 0;
    virtual bool nodeRevoked(const std::string &node_id) const = 0;
    virtual bool previouslyApproved(const Subject &subject) const = 0;

    /** Returns after commit; CreationError reports the failure and whether rollback is confirmed. */
    virtual void create(const Certificate &certificate, const CreationAdmission &admission,
                        bool loaded = false) = 0;
    virtual bool findRenewal(const Subject &subject, uint64_t excluded_serial,
                             const std::vector<int> &states, Certificate &certificate) const = 0;
    virtual void updateStatus(uint64_t serial, int state, int approval, int64_t now,
                              const std::vector<int> &allowed_states) = 0;
    virtual void renew(uint64_t serial, int state, int64_t renew_by, int64_t now) = 0;
    virtual void touch(uint64_t serial, int64_t now) = 0;

    virtual std::string requestId(uint64_t serial) const = 0;
    virtual void storeRequestId(uint64_t serial, const std::string &request_id,
                                const std::string &key_digest, int64_t created) = 0;

    /** Visits candidates synchronously in listing order; false stops the scan. */
    virtual void list(ListView view, int64_t now, int64_t expiry_window,
                      const cert::CertFilter *filter,
                      const std::function<bool(const Certificate &)> &visit) const = 0;
    virtual bool next(MonitorSelection selection, int64_t now, const std::vector<int> &states,
                      StatusEntry &entry, int64_t status_validity = 0,
                      const std::string &full_skid = {}) const = 0;
    virtual std::vector<StatusEntry> answerable(int64_t now) const = 0;

    virtual std::vector<Certificate> snapshot() const = 0;
    virtual bool readForSync(uint64_t serial, Certificate &certificate) const = 0;
    virtual bool peerStatus(uint64_t serial, bool &found, int &state) const = 0;
    /** Returns whether the peer write prepared, not whether its execution committed. */
    virtual bool writePeer(const Certificate &certificate, bool exists) = 0;
};

using StoragePtr = std::unique_ptr<CertificateStorage>;

/** Opens the provider compiled in by PVXS_CMS_STORAGE; the SQLite provider takes a database file path. */
StoragePtr openCertificateStorage(const std::string &filename);

}  // namespace storage
}  // namespace cms

#endif  // CMS_CERTSTORAGE_H
