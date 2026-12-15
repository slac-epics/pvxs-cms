/**
 * Copyright - See the COPYRIGHT that is included with this distribution.
 * pvxs is distributed subject to a Software License Agreement found
 * in file LICENSE that is included with this distribution.
 */

#ifndef PVXS_CERTLIST_H_
#define PVXS_CERTLIST_H_

#include <ctime>
#include <string>
#include <vector>

#include <pvxs/data.h>

#include "certstorage.h"
#include "certfilter.h"
#include "certlistcols.h"
#include "certstatus.h"

namespace cms {
namespace cert {

/**
 * @brief Which certificates a listing covers.
 *
 * The three monitored views take no parameter - a display tool can parse only a field
 * clause out of a process variable name, so it has no way to send one - which is why each
 * view is its own fixed name rather than one name with an argument.
 */
using CertListView = storage::ListView;

/**
 * @brief One certificate, with every column already rendered as the string it is served as.
 *
 * Rendered here, because the normative table carries scalar arrays alone, so what the server
 * puts in the column is exactly what a viewer shows.
 */
/**
 * @brief The trust anchor this manager issues beneath, for the listing.
 *
 * Assembled from the certificate the manager loaded rather than selected by the listing query,
 * because the anchor is not always in the certificates table. A manager that signs with an
 * intermediate stands beneath somebody else's root: nothing here issued it, nothing here can be
 * asked about it, and this is the only way it appears in a listing at all.
 *
 * A manager that signs with its own self-signed root is the other case. There the same
 * certificate is also a row of the certificates table, and the listing reads its certificate status back
 * from storage so that the two rows agree.
 *
 * It is listed because of when it expires. Every certificate beneath it stops working the day
 * it does, and an authority that appears in no listing is one nobody is watching the calendar
 * for.
 */
struct RootAuthority {
    bool names_responder{false};  //!< whether the certificate says where its revocation is published
    certstatus_t status{UNKNOWN};  //!< what that responder says, or UNKNOWN when there is none
    std::string cert_id;          //!< its own subject key identifier and serial, since it issued itself
    std::string common_name, organization, country;
    std::vector<std::string> organizational_units;
    uint64_t serial{0};
    time_t not_before{0}, not_after{0};
};

struct CertListRow {
    std::string cert_id;         //!< issuer id and serial, the form a status channel name accepts
    std::string type;            //!< what the certificate is for, from its stored usage
    std::string subject;         //!< CN=...,OU=...,O=...,C=..., canonical order, empty parts omitted
    std::string status;          //!< status by name, including UNKNOWN
    std::string expires;         //!< fixed-width year-first date
    std::string issued;          //!< fixed-width year-first date
    std::string status_changed;  //!< fixed-width year-first date
    std::string renew_by;        //!< fixed-width year-first date
    std::string request_id;      //!< empty unless the caller is an administrator and one exists
};

/**
 * @brief Render a subject in the one canonical order, whatever order the certificate carries.
 *
 * `CN=...,OU=...,O=...,C=...`, omitting parts that are empty. Canonical rather than copied:
 * certificates issued before the leaf-first subject order change carry common name, country,
 * organization, unit, and a certificate from another authority can carry any order at all.
 * The column's text can be pasted into an access security file.
 *
 * Multiple organizational unit values keep their relative order among themselves.
 */
std::string renderSubject(const std::string &common_name, const std::vector<std::string> &organizational_units,
                          const std::string &organization, const std::string &country);

/**
 * @brief Name what a certificate is for, from its stored key usage and extended key usage.
 *
 * A certificate stored before those were recorded has neither, and is named as unknown rather
 * than being silently reported as the most common kind.
 */
std::string renderCertType(const std::string &key_usage, const std::string &extended_key_usage);

/**
 * @brief Read the certificates a view covers, in the order the view serves them.
 *
 * @param certs_db      certificate storage
 * @param view          which certificates to read
 * @param issuer_id     the serving issuer, used to build the certificate identifier column
 * @param with_request_id  fill the request identifier column; left empty for everyone else
 * @param expiry_window_secs  how far ahead Expiring looks, ignored by the other views
 * @param filter         narrows the result; every candidate is checked against the whole expression
 * @return the rows, already rendered, in the order the view serves them
 */
std::vector<CertListRow> queryCertList(storage::CertificateStorage *certs_db, CertListView view, const std::string &issuer_id,
                                       bool with_request_id, time_t expiry_window_secs,
                                       const CertFilter *filter = nullptr,
                                       const RootAuthority *root = nullptr);

/**
 * @brief Build the normative table a listing is served as.
 *
 * Every column is a scalar array: the helper rejects an array element type outright, and the
 * normative type is defined as scalar arrays plus labels and the optional structures. So a
 * subject stays one rendered string and repeated organizations cannot become a nested list.
 *
 * @param rows           the rows to serve
 * @param with_request_id  include the request identifier column
 * @param expiry_window_secs  stated in the Expires label where the view is the expiring one,
 *                            since the structure has nowhere else to put it; zero for the others
 * @return a `epics:nt/NTTable:1.0` value with its timeStamp set to now
 */
Value buildCertListTable(const std::vector<CertListRow> &rows, bool with_request_id, time_t expiry_window_secs);

/** The column names a listing carries, in order. */
std::vector<std::string> certListColumns(bool with_request_id);

}  // namespace cert
}  // namespace cms

#endif  // PVXS_CERTLIST_H_
