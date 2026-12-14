/**
 * Copyright - See the COPYRIGHT that is included with this distribution.
 * pvxs is distributed subject to a Software License Agreement found
 * in file LICENSE that is included with this distribution.
 */

#include "certlist.h"

#include <stdexcept>

#include <pvxs/nt.h>

#include "certdate.h"
#include "certstatus.h"

namespace cms {
namespace cert {

namespace {

/** Column label text. Any unit belongs here: the structure has nowhere else to put one. */
struct ColumnSpec {
    const char *name;
    const char *label;
};

const ColumnSpec kColumns[] = {
    {certlistcol::kCertId, "Certificate"},
    {certlistcol::kType, "Type"},
    {certlistcol::kSubject, "Subject"},
    {certlistcol::kStatus, "Status"},
    {certlistcol::kExpires, "Expires"},
    {certlistcol::kIssued, "Issued"},
    {certlistcol::kStatusChanged, "Status changed"},
    {certlistcol::kRenewBy, "Renew by"},
};

/** Renders a stored time as the fixed-width year-first string every date column carries. */
std::string renderDate(const time_t when) { return when ? CertDate(when).s : std::string{}; }

storage::RecordedStatus recordedStatus(storage::CertificateStorage *store, const uint64_t serial) {
    try {
        return store->status(serial);
    } catch (const std::logic_error &error) {
        throw std::runtime_error(error.what());
    }
}

}  // namespace

std::string renderSubject(const std::string &common_name, const std::vector<std::string> &organizational_units,
                          const std::string &organization, const std::string &country) {
    std::string subject;
    const auto append = [&subject](const char *key, const std::string &value) {
        if (value.empty()) return;
        if (!subject.empty()) subject += ",";
        subject += key;
        subject += "=";
        subject += value;
    };
    append("CN", common_name);
    // One part per unit, innermost first, the same order the certificate subject itself carries.
    // Read left to right the whole thing is a containment path: each part encloses the one before.
    for (const auto &organizational_unit : organizational_units) append("OU", organizational_unit);
    append("O", organization);
    append("C", country);
    return subject;
}

std::string renderCertType(const std::string &key_usage, const std::string &extended_key_usage) {
    // Nothing stored means the certificate predates the type being recorded. Say so, rather
    // than let it read as the most common kind and be believed.
    if (key_usage.empty() && extended_key_usage.empty()) return "UNKNOWN";

    // Signing other certificates is decided first, because it is the one capability nothing
    // else has. An authority is normally also allowed to serve and to connect - every
    // intermediate this system issues carries both web authentication usages - so asking what
    // it serves before asking whether it signs reports an authority as an ordinary controller.
    if (key_usage.find("Certificate Sign") != std::string::npos ||
        key_usage.find("keyCertSign") != std::string::npos) {
        return "CERT_AUTH";
    }

    const bool serves = extended_key_usage.find("TLS Web Server Authentication") != std::string::npos ||
                        extended_key_usage.find("serverAuth") != std::string::npos;
    const bool connects = extended_key_usage.find("TLS Web Client Authentication") != std::string::npos ||
                          extended_key_usage.find("clientAuth") != std::string::npos;

    // A certificate that does both is what an input/output controller is issued: it serves its
    // own process variables and connects onward as a client.
    if (serves && connects) return "IOC";
    if (serves) return "SERVER";
    if (connects) return "CLIENT";

    return "UNKNOWN";
}

/** What the Type column says for the facility root: an authority that issued itself. */
const char *const kRootAuthorityType = "ROOT_AUTH";

/**
 * What the request column says for a trust anchor this manager holds and issued.
 *
 * The opposite of EXTERN in the same one-word vocabulary, and the whole of what the column has
 * left to say: the certificate signed itself, so no request was ever made for it, and its
 * certificate status is this manager's own record rather than anybody else's answer.
 */
const char *const kRootIssuedHere = "SELF";

std::vector<std::string> certListColumns(const bool with_request_id) {
    std::vector<std::string> names;
    names.reserve(sizeof(kColumns) / sizeof(kColumns[0]) + 1);
    for (const auto &column : kColumns) names.emplace_back(column.name);
    if (with_request_id) names.emplace_back(certlistcol::kRequestId);
    return names;
}

std::vector<CertListRow> queryCertList(storage::CertificateStorage *certs_db, const CertListView view,
                                       const std::string &issuer_id, const bool with_request_id,
                                       const time_t expiry_window_secs, const CertFilter *filter,
                                       const RootAuthority *root) {
    if (filter && !filter->possibleFor(issuer_id)) return {};
    std::vector<CertListRow> rows;
    certs_db->list(view, timeNow(), expiry_window_secs, filter, [&](const storage::Certificate &record) {
        CertListRow row;
        row.cert_id = getCertId(issuer_id, record.serial);
        row.subject = renderSubject(record.cn, record.units, record.o, record.c);
        row.status = CERT_STATE(record.status);
        row.status_changed = renderDate(record.status_date);
        row.issued = renderDate(record.not_before);
        row.expires = renderDate(record.not_after);
        row.renew_by = renderDate(record.renew_by);
        row.type = renderCertType(record.key_usage, record.extended_key_usage);
        row.request_id = with_request_id ? record.request_id : std::string{};
        if (filter) {
            if (rows.size() >= kFilterMaxRows) return false;
            FilterRow candidate;
            candidate.cert_id = row.cert_id;
            candidate.serial = record.serial;
            candidate.common_name = record.cn;
            candidate.organization = record.o;
            candidate.organizational_units = record.units;
            candidate.country = record.c;
            candidate.type = row.type;
            candidate.status = record.status;
            candidate.status_date = record.status_date;
            candidate.not_before = record.not_before;
            candidate.not_after = record.not_after;
            candidate.renew_by = record.renew_by;
            if (!filter->matches(candidate)) return true;
        }
        rows.push_back(std::move(row));
        return true;
    });

    // The trust anchor, which the query above reaches only when this manager issued it, and
    // then only under its other heading. It is offered to the same two tests every other row
    // passed: the view, and then the whole filter expression. Nothing that was never requested
    // can be awaiting a decision, so the view of requests awaiting one is the only place it can
    // never appear.
    if (root && view != CertListView::PendingApproval) {
        // A manager that signs with its own self-signed root holds that root in its own
        // certificates table, and there is exactly one truth about a certificate's certificate status:
        // what this manager recorded. Taking it from anywhere else makes the anchor's row
        // contradict the row for the same certificate a few lines above it.
        const auto recorded = recordedStatus(certs_db, root->serial);
        const auto status = recorded.recorded ? recorded.status : root->status;

        const auto now = time(nullptr);
        const bool within_view = view != CertListView::Expiring ||
                                 (root->not_after >= now && root->not_after <= now + expiry_window_secs);
        bool wanted = within_view;
        if (wanted && filter) {
            FilterRow candidate;
            candidate.cert_id = root->cert_id;
            candidate.serial = root->serial;
            candidate.common_name = root->common_name;
            candidate.organization = root->organization;
            candidate.organizational_units = root->organizational_units;
            candidate.country = root->country;
            candidate.type = kRootAuthorityType;
            candidate.status = static_cast<int>(status);
            candidate.status_date = recorded.status_date;
            candidate.not_before = root->not_before;
            candidate.not_after = root->not_after;
            candidate.renew_by = recorded.renew_by;
            wanted = filter->matches(candidate);
        }
        if (wanted) {
            CertListRow row;
            row.cert_id = root->cert_id;
            row.type = kRootAuthorityType;
            row.subject = renderSubject(root->common_name, root->organizational_units, root->organization,
                                        root->country);
            row.status = CERT_STATE(static_cast<int>(status));
            row.issued = renderDate(root->not_before);
            row.expires = renderDate(root->not_after);
            // Empty for a root nobody here issued: nothing changed its certificate status and nothing
            // here will renew it, both being the authority's own business.
            row.status_changed = renderDate(recorded.status_date);
            row.renew_by = renderDate(recorded.renew_by);
            // The column that carries a request identifier everywhere else says instead where
            // this row's certificate status comes from, because the anchor was never requested.
            if (with_request_id) {
                row.request_id = recorded.recorded ? kRootIssuedHere
                                                   : (root->names_responder ? "EXTERN OCSP" : "EXTERN");
            }
            rows.push_back(std::move(row));
        }
    }

    return rows;
}

Value buildCertListTable(const std::vector<CertListRow> &rows, const bool with_request_id,
                         const time_t expiry_window_secs) {
    nt::NTTable builder;

    // The window the expiring view uses goes in the label, because a normative table carries
    // no per-column display information and there is nowhere else for it.
    std::string expires_label{"Expires"};
    if (expiry_window_secs > 0) {
        expires_label += " (within ";
        expires_label += std::to_string(expiry_window_secs / (24 * 60 * 60));
        expires_label += " days)";
    }

    for (const auto &column : kColumns) {
        const char *label = column.label;
        if (column.name == std::string(certlistcol::kExpires)) label = expires_label.c_str();
        builder.add_column(TypeCode::String, column.name, label);
    }
    if (with_request_id) {
        builder.add_column(TypeCode::String, certlistcol::kRequestId, "Request");
    }

    auto table = builder.create();

    const auto fill = [&rows, &table](const char *name, std::string CertListRow::*field) {
        shared_array<std::string> values(rows.size());
        for (size_t i = 0; i < rows.size(); ++i) values[i] = rows[i].*field;
        table["value"][name] = values.freeze();
    };

    fill(certlistcol::kCertId, &CertListRow::cert_id);
    fill(certlistcol::kType, &CertListRow::type);
    fill(certlistcol::kSubject, &CertListRow::subject);
    fill(certlistcol::kStatus, &CertListRow::status);
    fill(certlistcol::kExpires, &CertListRow::expires);
    fill(certlistcol::kIssued, &CertListRow::issued);
    fill(certlistcol::kStatusChanged, &CertListRow::status_changed);
    fill(certlistcol::kRenewBy, &CertListRow::renew_by);
    if (with_request_id) fill(certlistcol::kRequestId, &CertListRow::request_id);

    // The one real time in this result: when the listing was made. Every other time here is a
    // property of a certificate, and is carried as a rendered string in its own column.
    const auto generated = timeNow();
    table["timeStamp.secondsPastEpoch"] = generated;
    table["timeStamp.nanoseconds"] = 0u;

    return table;
}

}  // namespace cert
}  // namespace cms
