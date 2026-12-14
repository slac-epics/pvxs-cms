/**
 * Copyright - See the COPYRIGHT that is included with this distribution.
 * pvxs is distributed subject to a Software License Agreement found
 * in file LICENSE that is included with this distribution.
 */

#ifndef CMS_SQLITESTORAGE_H
#define CMS_SQLITESTORAGE_H

#include "certstorage.h"

struct sqlite3;

namespace cms {
namespace storage {

/** Borrows a connection without initializing or closing it; the caller coordinates external access. */
StoragePtr borrowSqliteStorage(sqlite3 *database);

}  // namespace storage
}  // namespace cms

#endif  // CMS_SQLITESTORAGE_H
