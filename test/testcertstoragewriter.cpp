/**
 * Copyright - See the COPYRIGHT that is included with this distribution.
 * pvxs is distributed subject to a Software License Agreement found
 * in file LICENSE that is included with this distribution.
 */

#include <iostream>
#include <stdexcept>

#include "certstoragecreation.h"

int main(int argc, char **argv) {
    try {
        if (argc != 4) throw std::runtime_error("Expected database, serial, and admission mode");
        const std::string mode(argv[3]);
        if (mode != "allow" && mode != "reject") throw std::runtime_error("Unknown admission mode");
        const auto admission = mode == "allow"
                                   ? cms::storage::CreationAdmission::allowSubjectOverlap()
                                   : cms::storage::CreationAdmission::rejectMatchingSubjectIn(
                                         {cms::cert::VALID, cms::cert::PENDING_APPROVAL,
                                          cms::cert::PENDING_RENEWAL, cms::cert::PENDING});
        auto record = cms::test::certificate(std::stoull(argv[2]));
        record.skid += argv[2];
        std::string error;
        cms::test::CreationResult result;
        {
            auto provider = cms::storage::openCertificateStorage(argv[1]);
            std::cout.put('R').flush();
            char release;
            if (!std::cin.get(release) || release != 'G') throw std::runtime_error("Creation barrier closed");
            result = cms::test::tryCreate(*provider, record, admission, error);
        }
        if (result == cms::test::StorageFailure) std::cerr << "# Storage writer: " << error << '\n';
        std::cout.put('0' + result).flush();
        return 0;
    } catch (const std::exception &error) {
        std::cerr << "# Storage writer: " << error.what() << '\n';
        return 1;
    }
}
