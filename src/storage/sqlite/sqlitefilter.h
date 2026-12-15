/**
 * Copyright - See the COPYRIGHT that is included with this distribution.
 * pvxs is distributed subject to a Software License Agreement found
 * in file LICENSE that is included with this distribution.
 */

#ifndef CMS_SQLITEFILTER_H
#define CMS_SQLITEFILTER_H

#include "certfilter.h"

namespace cms {
namespace storage {

struct SqliteFilter {
    std::string condition;
    std::vector<cert::FilterValue> bindings;
};

/** Narrows candidates without excluding any row that the complete filter matches. */
SqliteFilter compileSqliteFilter(const cert::CertFilter &filter);

}  // namespace storage
}  // namespace cms

#endif  // CMS_SQLITEFILTER_H
