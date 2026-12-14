/**
 * Copyright - See the COPYRIGHT that is included with this distribution.
 * pvxs is distributed subject to a Software License Agreement found
 * in file LICENSE that is included with this distribution.
 */

#ifndef PVXS_PVACMS_H
#define PVXS_PVACMS_H

#include <list>
#include <tuple>
#include <vector>

#include "certfactory.h"
#include "certstorage.h"
#include "configcms.h"
#include "ocspstatusmonitor.h"
#include "serverev.h"
#include "wildcardpv.h"

namespace cms {
using pvxs::Value;
namespace server = pvxs::server;
using namespace ::cms::cert;
using cms::detail::ossl_ptr;
using cms::detail::ossl_shared_ptr;
using cms::detail::ServerEv;
using cms::storage::StoragePtr;

class StatusMonitor {
public:
    ConfigCms &config_;
    StoragePtr &certs_db_;
    std::string &issuer_id_;
    server::WildcardPV &status_pv_;
    ossl_ptr<X509> &cert_auth_cert_;
    ossl_ptr<EVP_PKEY> &cert_auth_pkey_;
    ossl_shared_ptr<STACK_OF(X509)> &cert_auth_cert_chain_;

    StatusMonitor(ConfigCms &config, StoragePtr &certs_db, std::string &issuer_id,
                  server::WildcardPV &status_pv, ossl_ptr<X509> &cert_auth_cert,
                  ossl_ptr<EVP_PKEY> &cert_auth_pkey, ossl_shared_ptr<STACK_OF(X509)> &cert_auth_chain)
        : config_(config), certs_db_(certs_db), issuer_id_(issuer_id), status_pv_(status_pv),
          cert_auth_cert_(cert_auth_cert), cert_auth_pkey_(cert_auth_pkey),
          cert_auth_cert_chain_(cert_auth_chain) {}
};

void checkForDuplicates(const StoragePtr &certs_db, const CertFactory &cert_factory);
CertData createCertAuthCertificate(const ConfigCms &config, StoragePtr &certs_db, const std::shared_ptr<KeyPair> &key_pair);
ossl_ptr<X509> createCertificate(StoragePtr &certs_db, CertFactory &cert_factory);
std::string createCertificatePemString(StoragePtr &certs_db, CertFactory &cert_factory);
void createServerCertificate(const ConfigCms &config, StoragePtr &certs_db, const ossl_ptr<X509> &cert_auth_cert,
                             const ossl_ptr<EVP_PKEY> &cert_auth_pkey,
                             const ossl_shared_ptr<STACK_OF(X509)> &cert_auth_chain,
                             const std::shared_ptr<KeyPair> &key_pair);
void ensureServerCertificateExists(const ConfigCms &config, StoragePtr &certs_db, const ossl_ptr<X509> &cert_auth_cert,
                                   const ossl_ptr<EVP_PKEY> &cert_auth_pkey,
                                   const ossl_shared_ptr<STACK_OF(X509)> &cert_auth_chain);
void ensureValidityCompatible(const CertFactory &cert_factory);
uint64_t generateSerial();

std::tuple<certstatus_t, time_t> getCertificateStatus(const StoragePtr &certs_db, uint64_t serial);
void getWorstCertificateStatus(const StoragePtr &certs_db, uint64_t serial,
                               certstatus_t &worst_status, time_t &worst_status_time);
DbCert getCertificateValidity(const StoragePtr &certs_db, uint64_t serial);
std::string getCertificateSkid(const StoragePtr &certs_db, uint64_t serial);
std::string getCertificateCommonName(const StoragePtr &certs_db, uint64_t serial);
bool isNodeCertRevoked(const StoragePtr &certs_db, const std::string &node_id);
std::string extractCountryCode(const std::string &locale_str);
std::string getCountryCode();
Value getCreatePrototype(const std::vector<pvxs::Member> &response_fields = {});
time_t getNotAfterTimeFromCert(const X509 *cert);
time_t getNotBeforeTimeFromCert(const X509 *cert);
void getOrCreateCertAuthCertificate(const ConfigCms &config, StoragePtr &certs_db,
                                   ossl_ptr<X509> &cert_auth_cert, ossl_ptr<EVP_PKEY> &cert_auth_pkey,
                                   ossl_shared_ptr<STACK_OF(X509)> &cert_auth_chain,
                                   ossl_ptr<X509> &cert_auth_root_cert, bool &is_initialising);
std::vector<std::string> getCertPaths(const CertData &cert_data);
std::string toACFAuth(const std::string &id, const CertData &cert_data);
std::string toACFYamlAuth(const std::string &id, const CertData &cert_data);
void createDefaultAdminACF(const ConfigCms &config, const CertData &cert_data);
void createAdminClientCert(const ConfigCms &config, StoragePtr &certs_db,
                           const ossl_ptr<EVP_PKEY> &cert_auth_pkey, const ossl_ptr<X509> &cert_auth_cert,
                           const ossl_shared_ptr<STACK_OF(X509)> &cert_auth_chain,
                           const std::string &admin_name = "admin");
void initCertsDatabase(StoragePtr &certs_db, const std::string &db_file);
int64_t onCreateCertificate(ConfigCms &config, StoragePtr &certs_db, server::WildcardPV &pv,
                            std::unique_ptr<server::ExecOp> &&op, Value &&args,
                            const ossl_ptr<EVP_PKEY> &cert_auth_pkey, const ossl_ptr<X509> &cert_auth_cert,
                            const ossl_shared_ptr<STACK_OF(X509)> &cert_auth_chain, std::string issuer_id);
bool getPriorApprovalStatus(const StoragePtr &certs_db, const std::string &name, const std::string &country,
                            const std::string &organization, const std::vector<std::string> &units);
void onGetStatus(const ConfigCms &config, const StoragePtr &certs_db, const std::string &our_issuer_id,
                 server::WildcardPV &status_pv, const std::string &pv_name, uint64_t serial,
                 const std::string &issuer_id, const ossl_ptr<EVP_PKEY> &cert_auth_pkey,
                 const ossl_ptr<X509> &cert_auth_cert, const ossl_shared_ptr<STACK_OF(X509)> &cert_auth_chain,
                 const OcspStatusMonitor &ocsp_status_monitor);
void onRevoke(const ConfigCms &config, const StoragePtr &certs_db, const std::string &our_issuer_id,
              server::WildcardPV &status_pv, std::unique_ptr<server::ExecOp> &&op,
              const std::string &pv_name, const std::list<std::string> &parameters,
              const ossl_ptr<EVP_PKEY> &cert_auth_pkey, const ossl_ptr<X509> &cert_auth_cert,
              const ossl_shared_ptr<STACK_OF(X509)> &cert_auth_chain);
void onApprove(const ConfigCms &config, const StoragePtr &certs_db, const std::string &our_issuer_id,
               server::WildcardPV &status_pv, std::unique_ptr<server::ExecOp> &&op,
               const std::string &pv_name, const std::list<std::string> &parameters,
               const ossl_ptr<EVP_PKEY> &cert_auth_pkey, const ossl_ptr<X509> &cert_auth_cert,
               const ossl_shared_ptr<STACK_OF(X509)> &cert_auth_chain);
void onDeny(const ConfigCms &config, const StoragePtr &certs_db, const std::string &our_issuer_id,
            server::WildcardPV &status_pv, std::unique_ptr<server::ExecOp> &&op,
            const std::string &pv_name, const std::list<std::string> &parameters,
            const ossl_ptr<EVP_PKEY> &cert_auth_pkey, const ossl_ptr<X509> &cert_auth_cert,
            const ossl_shared_ptr<STACK_OF(X509)> &cert_auth_chain);
int readOptions(ConfigCms &config, int argc, char *argv[], bool &verbose);
void updateCertificateStatus(const StoragePtr &certs_db, uint64_t serial, certstatus_t cert_status,
                             int approval_status, const std::vector<certstatus_t> &valid_status = {PENDING_APPROVAL, PENDING, VALID});
void updateCertificateRenewalStatus(const StoragePtr &certs_db, uint64_t serial, certstatus_t cert_status, time_t renew_by);
void touchCertificateStatus(const StoragePtr &certs_db, uint64_t serial);
certstatus_t storeCertificate(const StoragePtr &certs_db, CertFactory &cert_factory);
timeval statusMonitor(const StatusMonitor &status_monitor_params);
Value postCertificateStatus(server::WildcardPV &status_pv, const std::string &pv_name,
                            uint64_t serial, const PVACertificateStatus &cert_status = {});
uint64_t getParameters(const std::list<std::string> &parameters);
template <typename T>
void setValue(Value &target, const std::string &field, const T &new_value);

}  // namespace cms

#endif  // PVXS_PVACMS_H
