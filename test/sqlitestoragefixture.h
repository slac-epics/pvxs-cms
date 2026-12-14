/**
 * Copyright - See the COPYRIGHT that is included with this distribution.
 * pvxs is distributed subject to a Software License Agreement found
 * in file LICENSE that is included with this distribution.
 */

#ifndef CMS_TEST_SQLITESTORAGEFIXTURE_H
#define CMS_TEST_SQLITESTORAGEFIXTURE_H

#include <sqlite3.h>

#include "certlist.h"
#include "clusterdiscovery.h"
#include "sqlitestorage.h"

namespace cms {
namespace test {

/** Runs existing native-connection fixtures through the storage interface. */
inline std::vector<cert::CertListRow> queryCertList(
    sqlite3 *database, cert::CertListView view, const std::string &issuer, bool with_request_id,
    time_t expiry_window, const cert::CertFilter *filter = nullptr, const cert::RootAuthority *root = nullptr) {
    auto provider = storage::borrowSqliteStorage(database);
    return cert::queryCertList(provider.get(), view, issuer, with_request_id, expiry_window, filter, root);
}

inline pvxs::Value serializeCertsTable(
    sqlite3 *database, const std::string &node_id, const std::vector<cluster::ClusterMember> &members,
    const pvxs::Value &prototype = pvxs::Value()) {
    auto provider = storage::borrowSqliteStorage(database);
    return cluster::serializeCertsTable(provider.get(), node_id, members, prototype);
}

inline cluster::SyncMergeResult applySyncSnapshot(
    sqlite3 *database, epicsMutex &lock, const pvxs::Value &snapshot) {
    auto provider = storage::borrowSqliteStorage(database);
    return cluster::applySyncSnapshot(provider.get(), lock, snapshot);
}

}  // namespace test
}  // namespace cms

#endif  // CMS_TEST_SQLITESTORAGEFIXTURE_H
