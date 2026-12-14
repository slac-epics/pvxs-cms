/**
 * Copyright - See the COPYRIGHT that is included with this distribution.
 * pvxs is distributed subject to a Software License Agreement found
 * in file LICENSE that is included with this distribution.
 */

#ifndef CMS_TEST_CERTSTORAGECREATION_H
#define CMS_TEST_CERTSTORAGECREATION_H

#include <exception>
#include <string>

#include "certstatus.h"
#include "certstorage.h"

namespace cms {
namespace test {

inline storage::Certificate certificate(uint64_t serial = 1) {
    storage::Certificate record;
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
    record.status = cert::VALID;
    record.status_date = 100;
    record.created_date = 100;
    record.key_usage = "Digital Signature";
    record.extended_key_usage = "TLS Web Client Authentication";
    return record;
}

enum CreationResult { Committed = 0, AdmissionRejected = 2, SerialConflict = 3, StorageFailure = 4 };

inline CreationResult tryCreate(storage::CertificateStorage &provider, const storage::Certificate &record,
                                const storage::CreationAdmission &admission, std::string &error) {
    try {
        provider.create(record, admission);
        return Committed;
    } catch (const storage::CreationError &failure) {
        error = failure.what();
        if (failure.outcome() == storage::CreationOutcome::NotCommitted) {
            if (failure.failure() == storage::CreationFailure::SubjectRejected) return AdmissionRejected;
            if (failure.failure() == storage::CreationFailure::SerialConflict) return SerialConflict;
        }
        return StorageFailure;
    } catch (const std::exception &failure) {
        error = failure.what();
        return StorageFailure;
    }
}

}  // namespace test
}  // namespace cms

#endif  // CMS_TEST_CERTSTORAGECREATION_H
