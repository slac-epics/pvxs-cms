/**
 * Copyright - See the COPYRIGHT that is included with this distribution.
 * pvxs is distributed subject to a Software License Agreement found
 * in file LICENSE that is included with this distribution.
 */

#ifndef CMS_SQLITESCHEMA_H
#define CMS_SQLITESCHEMA_H

#define SQL_CREATE_DB_FILE              \
    "BEGIN TRANSACTION; "               \
    "CREATE TABLE IF NOT EXISTS certs(" \
    "     serial INTEGER PRIMARY KEY,"  \
    "     skid TEXT,"                   \
    "     CN TEXT,"                     \
    "     O TEXT,"                      \
    "     OU TEXT,"                     \
    "     C TEXT,"                      \
    "     approved INTEGER,"            \
    "     not_before INTEGER,"          \
    "     not_after INTEGER,"           \
    "     renew_by INTEGER,"            \
    "     renewal_due INTEGER,"         \
    "     status INTEGER,"              \
    "     status_date INTEGER,"         \
    "     created_date INTEGER,"        \
    "     key_usage TEXT,"              \
    "     extended_key_usage TEXT"      \
    "); "                               \
    "CREATE INDEX IF NOT EXISTS idx_certs_skid " \
    "     ON certs(skid); "            \
    "CREATE INDEX IF NOT EXISTS idx_certs_status " \
    "     ON certs(status); "          \
    "CREATE INDEX IF NOT EXISTS idx_certs_identity " \
    "     ON certs(CN, O, OU, C, status, not_before); "     \
    "CREATE INDEX IF NOT EXISTS idx_certs_not_after_skid " \
    "     ON certs(not_after, skid); " \
    "CREATE INDEX IF NOT EXISTS idx_certs_validity " \
    "     ON certs(not_before, not_after) ; " \
    "COMMIT;"

// Columns present on the certificate table, so a database created before a column
// existed can be brought forward. The create statement only runs when the table is
// absent, so it never reaches an existing database.
#define SQL_CERTS_TABLE_COLUMNS       \
    "PRAGMA table_info(certs);"

#define SQL_ADD_CREATED_DATE          \
    "ALTER TABLE certs ADD COLUMN created_date INTEGER;"

#define SQL_ADD_KEY_USAGE             \
    "ALTER TABLE certs ADD COLUMN key_usage TEXT;"

#define SQL_ADD_EXTENDED_KEY_USAGE    \
    "ALTER TABLE certs ADD COLUMN extended_key_usage TEXT;"

// Rows written before the creation time existed cannot have one recovered. The start
// of validity is the closest thing the row holds and is used as an approximation.
#define SQL_BACKFILL_CREATED_DATE     \
    "UPDATE certs SET created_date = not_before WHERE created_date IS NULL;"

#define SQL_CHECK_EXISTS_DB_FILE       \
    "SELECT name "                     \
    "FROM sqlite_master "              \
    "WHERE type='table' "              \
    "  AND name='certs';"

#define SQL_CREATE_CERT               \
    "INSERT INTO certs ( "            \
    "     serial,"                    \
    "     skid,"                      \
    "     CN,"                        \
    "     O,"                         \
    "     OU,"                        \
    "     C,"                         \
    "     approved,"                  \
    "     not_before,"                \
    "     not_after,"                 \
    "     renew_by,"                  \
    "     renewal_due,"               \
    "     status,"                    \
    "     status_date,"               \
    "     created_date,"              \
    "     key_usage,"                 \
    "     extended_key_usage"         \
    ") "                              \
    "VALUES ("                        \
    "     :serial,"                   \
    "     :skid,"                     \
    "     :CN,"                       \
    "     :O,"                        \
    "     :OU,"                       \
    "     :C,"                        \
    "     :approved,"                 \
    "     :not_before,"               \
    "     :not_after,"                \
    "     :renew_by,"                 \
    "     0,"                         \
    "     :status,"                   \
    "     :status_date,"              \
    "     :created_date,"             \
    "     :key_usage,"                \
    "     :extended_key_usage"        \
    ")"

// The organizational units are not compared here. They are an ordered list of any length, so the
// test is appended by getOrganizationalUnitsClause: a count of the candidate's units followed by
// one positional equality test per requested value. `certs.OU` is deliberately left out of the
// comparison, because it is derived from the child table and matching on both would couple
// them.
#define SQL_DUPS_SUBJECT              \
    "SELECT COUNT(*) "                \
    "FROM certs "                     \
    "WHERE CN = :CN "                 \
    "  AND O = :O "                   \
    "  AND C = :C "

#define SQL_DUPS_SUBJECT_KEY_IDENTIFIER \
    "SELECT COUNT(*) "                  \
    "FROM certs "                       \
    "WHERE skid = :skid "

// Get the certificate due to be renewed
#define SQL_GET_RENEWED_CERT          \
    "SELECT serial"                   \
    "     , not_after "               \
    "     , renew_by "                \
    "     , status "                  \
    "FROM certs "                     \
    "WHERE CN = :CN "                 \
    "  AND O = :O "                   \
    "  AND C = :C "                   \
    "  AND status IN (:status0, :status1, :status2, :status3) " \
    "  AND serial != :serial "        \
    "  AND renewal_due != 0 "

// Appended after the organizational unit comparison, which must sit inside the WHERE clause
#define SQL_GET_RENEWED_CERT_TAIL     \
    " LIMIT 1 "

#define SQL_TOUCH_CERT_STATUS         \
    "UPDATE certs "                   \
    "SET status_date = :status_date " \
    "WHERE serial = :serial "

#define SQL_RENEW_CERTS               \
    "UPDATE certs "                   \
    "SET status = :status "           \
    "  , status_date = :status_date " \
    "  , renew_by = :renew_by "       \
    "  , renewal_due = 0 " \
    "WHERE serial = :serial "

#define SQL_FLAG_RENEW_CERTS          \
    "UPDATE certs "                   \
    "SET status_date = :status_date " \
    "  , renewal_due = 1 " \
    "WHERE serial = :serial "

#define SQL_CERT_STATUS               \
    "SELECT status "                  \
    "     , status_date "             \
    "FROM certs "                     \
    "WHERE serial = :serial"

#define SQL_CERT_SKID_BY_SERIAL       \
    "SELECT skid "                    \
    "FROM certs "                     \
    "WHERE serial = :serial"

#define SQL_CERT_CN_BY_SERIAL         \
    "SELECT CN "                      \
    "FROM certs "                     \
    "WHERE serial = :serial"

#define SQL_CERT_IS_NODE_REVOKED      \
    "SELECT 1 "                       \
    "FROM certs "                     \
    "WHERE skid LIKE :skid_prefix "   \
    "  AND status = :revoked "        \
    "LIMIT 1"

#define SQL_CERT_VALIDITY             \
    "SELECT not_before "              \
    "     , not_after "               \
    "     , renew_by "                \
    "FROM certs "                     \
    "WHERE serial = :serial"

#define SQL_CERT_SET_STATUS           \
    "UPDATE certs "                   \
    "SET status = :status "           \
    "  , status_date = :status_date " \
    "  , renewal_due = 0 "            \
    "WHERE serial = :serial "

#define SQL_CERT_SET_STATUS_W_APPROVAL \
    "UPDATE certs "                    \
    "SET status = :status "            \
    "  , approved = :approved "        \
    "  , status_date = :status_date "  \
    "  , renewal_due = 0 "            \
    "WHERE serial = :serial "

#define SQL_CERT_TO_VALID              \
    "SELECT serial "                   \
    "FROM certs "                      \
    "WHERE not_before <= :now "        \
    "  AND not_after > :now "          \
    "  AND (renew_by = 0 OR renew_by > :now) "

#define SQL_CERT_TO_EXPIRED            \
    "SELECT serial "                   \
    "FROM certs "                      \
    "WHERE not_after <= :now "

#define SQL_CERT_TO_EXPIRED_WITH_FULL_SKID \
    "SELECT serial "                       \
    "FROM certs "                          \
    "WHERE not_after <= :now "             \
    "  AND skid = :skid "

#define SQL_CERT_TO_PENDING_RENEWAL \
    "SELECT serial "                \
    "FROM certs "                   \
    "WHERE not_before <= :now "     \
    "  AND not_after > :now "       \
    "  AND renew_by != 0 "          \
    "  AND renew_by <= :now "

// Every certificate this service has a live answer for. Used when the authority above them
// changes, since that changes what each of them is told without any of them having changed.
#define SQL_CERT_CURRENTLY_ANSWERABLE  \
    "SELECT serial, status "           \
    "FROM certs "                      \
    "WHERE not_before <= :now "        \
    "  AND not_after > :now "

#define SQL_CERT_STATUS_NEARLY_INVALID \
    "SELECT serial, status "        \
    "FROM certs "                   \
    "WHERE not_before <= :now "     \
    "  AND not_after > :now "       \
    "  AND 2 * (:now - status_date) >= :status_validity "

#define SQL_CERT_NEARING_RENEWAL   \
    "SELECT serial "               \
    "FROM certs "                  \
    "WHERE renewal_due = 0 "       \
    "  AND not_before <= :now "    \
    "  AND not_after > :now "      \
    "  AND renew_by != 0 "         \
    "  AND 2 * :now >= status_date + renew_by "

#define SQL_PRIOR_APPROVAL_STATUS \
    "SELECT approved "            \
    "FROM certs "                 \
    "WHERE CN = :CN "             \
    "  AND O = :O "               \
    "  AND C = :C "

// Appended after the organizational unit comparison, which must sit inside the WHERE clause
#define SQL_PRIOR_APPROVAL_STATUS_TAIL \
    " ORDER BY status_date DESC LIMIT 1 "

#define SQL_SYNC_SELECT_ALL_CERTS          \
    "SELECT serial, skid, CN, O, OU, C, "  \
    "approved, not_before, not_after, "    \
    "renew_by, renewal_due, "              \
    "status, status_date "                 \
    "FROM certs"

#define SQL_SYNC_SELECT_CERT_BY_SERIAL     \
    "SELECT serial, skid, CN, O, OU, C, "  \
    "approved, not_before, not_after, "    \
    "renew_by, renewal_due, "              \
    "status, status_date "                 \
    "FROM certs WHERE serial = ?"

#define SQL_SYNC_CHECK_CERT_STATUS         \
    "SELECT status "                       \
    "FROM certs "                          \
    "WHERE serial = :serial"

#define SQL_SYNC_UPDATE_CERT               \
    "UPDATE certs "                        \
    "SET skid = :skid"                     \
    "  , CN = :CN"                         \
    "  , O = :O"                           \
    "  , OU = :OU"                         \
    "  , C = :C"                           \
    "  , approved = :approved"             \
    "  , not_before = :not_before"         \
    "  , not_after = :not_after"           \
    "  , renew_by = :renew_by"             \
    "  , renewal_due = :renewal_due"       \
    "  , status = :status"                 \
    "  , status_date = :status_date "      \
    "WHERE serial = :serial"

// A peer does not send a creation time, so the receiving node derives one from the
// start of validity: the same approximation used for rows written before the column
// existed. This keeps the exchanged structure unchanged.
#define SQL_SYNC_INSERT_CERT                    \
    "INSERT INTO certs ("                       \
    "     serial,"                              \
    "     skid,"                                \
    "     CN,"                                  \
    "     O,"                                   \
    "     OU,"                                  \
    "     C,"                                   \
    "     approved,"                            \
    "     not_before,"                          \
    "     not_after,"                           \
    "     renew_by,"                            \
    "     renewal_due,"                         \
    "     status,"                              \
    "     status_date,"                         \
    "     created_date"                         \
    ") "                                        \
    "VALUES ("                                  \
    "     :serial,"                             \
    "     :skid,"                               \
    "     :CN,"                                 \
    "     :O,"                                  \
    "     :OU,"                                 \
    "     :C,"                                  \
    "     :approved,"                           \
    "     :not_before,"                         \
    "     :not_after,"                          \
    "     :renew_by,"                           \
    "     :renewal_due,"                        \
    "     :status,"                             \
    "     :status_date,"                        \
    "     :not_before"                          \
    ")"


/**
 * The columns every certificate listing reads, and the order every listing returns.
 *
 * The request identifier is joined in rather than selected from certs: it lives in its own
 * table and is absent for any certificate created before it existed, so the outer join
 * leaves it null and the handler renders that as an empty string.
 *
 * Ordered by created_date descending, ties broken on the serial so the order is total. The
 * order has to be stable under an update, because a monitored table that re-sorts itself
 * moves the row the operator was about to click. created_date is the only column that
 * qualifies: it is written once. The serial is random, and not_before is the start of
 * validity, which for a future start date is later than the moment of creation.
 */
#define SQL_LIST_CERTS_COLUMNS        \
    "SELECT c.serial "                \
    "     , c.CN "                    \
    "     , c.O "                     \
    "     , c.OU "                    \
    "     , c.C "                     \
    "     , c.status "                \
    "     , c.status_date "           \
    "     , c.not_before "            \
    "     , c.not_after "             \
    "     , c.renew_by "              \
    "     , c.created_date "          \
    "     , c.key_usage "             \
    "     , c.extended_key_usage "    \
    "     , IFNULL(r.request_id, '') AS request_id " \
    "FROM certs c "                   \
    "LEFT JOIN cert_request_ids r ON r.serial = c.serial "

#define SQL_LIST_CERTS_ORDER          \
    "ORDER BY c.created_date DESC, c.serial ASC"

// A certificate's organizational units are read with their own statement, one indexed lookup per
// listed row (SQL_GET_SUBJECT_UNITS in certsubjectunits.h). A unit value may legally contain
// any separator, so the values are kept apart.

/** Every certificate. */
#define SQL_LIST_CERTS_ALL            \
    SQL_LIST_CERTS_COLUMNS            \
    SQL_LIST_CERTS_ORDER

/** Certificates awaiting an administrator's decision. */
#define SQL_LIST_CERTS_PENDING_APPROVAL \
    SQL_LIST_CERTS_COLUMNS              \
    "WHERE c.status = :pending_approval " \
    SQL_LIST_CERTS_ORDER

/** Certificates whose expiry falls inside the server's expiry window. */
#define SQL_LIST_CERTS_EXPIRING       \
    SQL_LIST_CERTS_COLUMNS            \
    "WHERE c.not_after >= :now AND c.not_after <= :window_end " \
    SQL_LIST_CERTS_ORDER

/**
 * What this manager records about one certificate, asked for by serial.
 *
 * Read for the trust anchor alone, outside the listing query, because the view and the filter
 * both narrow what that query returns.
 */
#define SQL_GET_CERT_STATUS         \
    "SELECT c.status, c.status_date, c.renew_by " \
    "FROM certs c WHERE c.serial = :serial"



/*
 * The table the identifier is recorded in, and the statements that use it.
 *
 * Its own table, not another column on the certificate table: an identifier is not a property
 * of a certificate, it is a record of one request for one, and only a request awaiting approval
 * has one. Keyed on the serial number, which is how the rest of the schema names a certificate.
 *
 * The create statement runs on every start, so a database made by an earlier version gains
 * this table.
 */
#define SQL_CREATE_REQUEST_ID_TABLE               \
    "CREATE TABLE IF NOT EXISTS cert_request_ids(" \
    "     serial INTEGER PRIMARY KEY,"            \
    "     request_id TEXT NOT NULL,"              \
    "     pub_key_digest TEXT NOT NULL,"          \
    "     created INTEGER NOT NULL"               \
    "); "                                         \
    "CREATE INDEX IF NOT EXISTS idx_cert_request_ids_request_id " \
    "     ON cert_request_ids(request_id);"

#define SQL_CREATE_REQUEST_ID         \
    "INSERT INTO cert_request_ids ( " \
    "     serial,"                    \
    "     request_id,"                \
    "     pub_key_digest,"            \
    "     created"                     \
    ") "                               \
    "VALUES ( "                        \
    "     :serial,"                    \
    "     :request_id,"                \
    "     :pub_key_digest,"            \
    "     :created"                    \
    ");"

#define SQL_REQUEST_ID_BY_SERIAL      \
    "SELECT request_id, pub_key_digest "  \
    "FROM cert_request_ids "          \
    "WHERE serial = :serial;"


#endif  // CMS_SQLITESCHEMA_H
