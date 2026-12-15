/**
 * Copyright - See the COPYRIGHT that is included with this distribution.
 * pvxs is distributed subject to a Software License Agreement found
 * in file LICENSE that is included with this distribution.
 */
/**
 * Renewal against a running pvacms and authnstd: the renewal hint carries the stored renew-by
 * date, the daemon renews in place on it, including a daemon started after the hint was sent,
 * a request with another key does not renew, a certificate past its renew-by date returns to
 * VALID in place, and neither an older certificate with the same key nor one whose renew-by date
 * is its expiry is renewed in place. An administrator can revoke a certificate past its renew-by
 * date. PVACMS refuses a put to a listing view and answers a request it cannot read with an error,
 * and the daemon refuses a put to its configuration channel. A daemon whose certificate is revoked
 * publishes the renew-by date of the one it is issued next.
 *
 * Dates are moved in the database so each step waits for one status-monitor pass, not for the
 * dates themselves.
 */

#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>

#include <asLib.h>
#include <epicsThread.h>
#include <epicsUnitTest.h>
#include <testMain.h>

#include <pvxs/client.h>
#include <pvxs/nt.h>

// pvacms writes an access security file with METHOD and AUTHORITY rules, which Base reads only
// when it defines EPICS_ASLIB_HAS_IDENTITY
#if defined(UNIX) && defined(EPICS_ASLIB_HAS_IDENTITY)
#include <csignal>
#include <fcntl.h>
#include <netinet/in.h>
#include <spawn.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#include <sqlite3.h>

extern char **environ;

namespace {

constexpr int kValid = 1;
constexpr int kPendingRenewal = 4;
constexpr int kRevoked = 6;
constexpr double kMonitorPass = 45.0;  // pvacms checks dates every 15 seconds

int freePort() {
    const int socket_fd = socket(AF_INET, SOCK_STREAM, 0);
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t length = sizeof(address);
    if (socket_fd < 0 || bind(socket_fd, reinterpret_cast<sockaddr *>(&address), sizeof(address)) != 0 ||
        getsockname(socket_fd, reinterpret_cast<sockaddr *>(&address), &length) != 0)
        testAbort("could not reserve a loopback port: %s", strerror(errno));
    close(socket_fd);
    return ntohs(address.sin_port);
}

std::string readFile(const std::string &path) {
    std::ifstream file(path.c_str());
    std::stringstream contents;
    contents << file.rdbuf();
    return contents.str();
}

// The test's own environment without anything that names a PVAccess service, a certificate
// store, or a log level.
std::vector<std::string> isolatedEnvironment(const std::vector<std::string> &settings) {
    std::vector<std::string> environment;
    for (char **entry = environ; *entry; ++entry) {
        const std::string variable(*entry);
        if (variable.compare(0, 9, "EPICS_PVA") == 0 || variable.compare(0, 4, "XDG_") == 0 ||
            variable.compare(0, 8, "PVXS_LOG") == 0)
            continue;
        environment.push_back(variable);
    }
    environment.insert(environment.end(), settings.begin(), settings.end());
    return environment;
}

struct Child {
    pid_t pid{0};
    std::string log;
    bool exited{false};
    int code{0};

    bool alive() {
        if (exited) return false;
        int status = 0;
        if (waitpid(pid, &status, WNOHANG) != pid) return true;
        exited = true;
        code = WIFEXITED(status) ? WEXITSTATUS(status) : 128 + WTERMSIG(status);
        return false;
    }

    bool waitExit(const double timeout) {
        for (double waited = 0; alive(); waited += 0.1) {
            if (waited >= timeout) return false;
            epicsThreadSleep(0.1);
        }
        return true;
    }

    void stop() {
        if (!alive()) return;
        kill(pid, SIGINT);
        if (waitExit(10)) return;
        kill(pid, SIGKILL);
        waitExit(10);
    }

    bool waitForText(const std::string &text, const double timeout) {
        for (double waited = 0; waited < timeout; waited += 0.2) {
            if (readFile(log).find(text) != std::string::npos) return true;
            if (!alive()) return readFile(log).find(text) != std::string::npos;
            epicsThreadSleep(0.2);
        }
        return false;
    }
};

Child start(const std::string &program, const std::vector<std::string> &arguments,
            const std::vector<std::string> &environment, const std::string &log) {
    posix_spawn_file_actions_t actions;
    posix_spawn_file_actions_init(&actions);
    posix_spawn_file_actions_addopen(&actions, STDOUT_FILENO, log.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
    posix_spawn_file_actions_adddup2(&actions, STDOUT_FILENO, STDERR_FILENO);
    std::vector<char *> argv{const_cast<char *>(program.c_str())};
    for (const auto &argument : arguments) argv.push_back(const_cast<char *>(argument.c_str()));
    argv.push_back(nullptr);
    std::vector<char *> envp;
    for (const auto &variable : environment) envp.push_back(const_cast<char *>(variable.c_str()));
    envp.push_back(nullptr);
    Child child;
    child.log = log;
    const int error = posix_spawn(&child.pid, program.c_str(), &actions, nullptr, argv.data(), envp.data());
    posix_spawn_file_actions_destroy(&actions);
    if (error) testAbort("could not start %s: %s", program.c_str(), strerror(error));
    return child;
}

// Runs a command to completion and returns its exit code, or -1 if it is still running after a minute.
int run(const std::string &program, const std::vector<std::string> &arguments,
        const std::vector<std::string> &environment, const std::string &log) {
    auto child = start(program, arguments, environment, log);
    if (child.waitExit(60)) return child.code;
    child.stop();
    return -1;
}

struct Row {
    int count{0};
    unsigned long long serial{0};
    int status{0};
    long long renew_by{0}, not_after{0};
    int renewal_due{0};
};

Row certificate(const std::string &database, const std::string &name) {
    Row row;
    sqlite3 *db = nullptr;
    if (sqlite3_open_v2(database.c_str(), &db, SQLITE_OPEN_READONLY, nullptr) == SQLITE_OK) {
        sqlite3_busy_timeout(db, 5000);
        sqlite3_stmt *statement = nullptr;
        if (sqlite3_prepare_v2(db,
                               "SELECT (SELECT COUNT(*) FROM certs WHERE CN = ?1), serial, status, renew_by, "
                               "not_after, renewal_due FROM certs WHERE CN = ?1 LIMIT 1",
                               -1, &statement, nullptr) == SQLITE_OK) {
            sqlite3_bind_text(statement, 1, name.c_str(), -1, SQLITE_TRANSIENT);
            if (sqlite3_step(statement) == SQLITE_ROW) {
                row.count = sqlite3_column_int(statement, 0);
                row.serial = static_cast<unsigned long long>(sqlite3_column_int64(statement, 1));
                row.status = sqlite3_column_int(statement, 2);
                row.renew_by = sqlite3_column_int64(statement, 3);
                row.not_after = sqlite3_column_int64(statement, 4);
                row.renewal_due = sqlite3_column_int(statement, 5);
            }
        }
        sqlite3_finalize(statement);
    }
    sqlite3_close(db);
    return row;
}

// Moves one stored date of the named certificate, as if time had passed.
void setDate(const std::string &database, const std::string &name, const char *column, const long long value) {
    sqlite3 *db = nullptr;
    if (sqlite3_open(database.c_str(), &db) != SQLITE_OK) testAbort("could not open %s", database.c_str());
    sqlite3_busy_timeout(db, 5000);
    const std::string sql = std::string("UPDATE certs SET ") + column + " = ?1 WHERE CN = ?2";
    sqlite3_stmt *statement = nullptr;
    if (sqlite3_prepare_v2(db, sql.c_str(), -1, &statement, nullptr) != SQLITE_OK)
        testAbort("could not prepare %s: %s", sql.c_str(), sqlite3_errmsg(db));
    sqlite3_bind_int64(statement, 1, value);
    sqlite3_bind_text(statement, 2, name.c_str(), -1, SQLITE_TRANSIENT);
    if (sqlite3_step(statement) != SQLITE_DONE) testAbort("could not update %s: %s", column, sqlite3_errmsg(db));
    sqlite3_finalize(statement);
    sqlite3_close(db);
}

// Runs one statement whose only parameter is the certificate's common name.
void execute(const std::string &database, const std::string &sql, const std::string &name) {
    sqlite3 *db = nullptr;
    if (sqlite3_open(database.c_str(), &db) != SQLITE_OK) testAbort("could not open %s", database.c_str());
    sqlite3_busy_timeout(db, 5000);
    sqlite3_stmt *statement = nullptr;
    if (sqlite3_prepare_v2(db, sql.c_str(), -1, &statement, nullptr) != SQLITE_OK)
        testAbort("could not prepare %s: %s", sql.c_str(), sqlite3_errmsg(db));
    sqlite3_bind_text(statement, 1, name.c_str(), -1, SQLITE_TRANSIENT);
    if (sqlite3_step(statement) != SQLITE_DONE) testAbort("could not run %s: %s", sql.c_str(), sqlite3_errmsg(db));
    sqlite3_finalize(statement);
    sqlite3_close(db);
}

// Reads one number from a query whose only parameter is the certificate's common name.
long long scalar(const std::string &database, const std::string &sql, const std::string &name) {
    long long value = -1;
    sqlite3 *db = nullptr;
    if (sqlite3_open_v2(database.c_str(), &db, SQLITE_OPEN_READONLY, nullptr) == SQLITE_OK) {
        sqlite3_busy_timeout(db, 5000);
        sqlite3_stmt *statement = nullptr;
        if (sqlite3_prepare_v2(db, sql.c_str(), -1, &statement, nullptr) == SQLITE_OK) {
            sqlite3_bind_text(statement, 1, name.c_str(), -1, SQLITE_TRANSIENT);
            if (sqlite3_step(statement) == SQLITE_ROW) value = sqlite3_column_int64(statement, 0);
        }
        sqlite3_finalize(statement);
    }
    sqlite3_close(db);
    return value;
}

// Sets the status date so that the next monitor pass sends the renewal hint.
void dueForHint(const std::string &database, const std::string &name) {
    const auto now = static_cast<long long>(time(nullptr));
    setDate(database, name, "status_date", 2 * now - certificate(database, name).renew_by - 5);
}

template <typename Condition>
bool waitFor(Condition condition, const double timeout) {
    for (double waited = 0; waited < timeout; waited += 0.5) {
        if (condition()) return true;
        epicsThreadSleep(0.5);
    }
    return condition();
}

// A client that reaches only the server on this loopback port
pvxs::client::Context loopbackClient(const std::string &port) {
    auto config = pvxs::client::Config{}.applyDefs({
        {"EPICS_PVA_NAME_SERVERS", "127.0.0.1:" + port},
        {"EPICS_PVA_AUTO_ADDR_LIST", "NO"},
        {"EPICS_PVA_ADDR_LIST", ""},
    });
    config.tls_disabled = true;
    return config.build();
}

// Shows a child's log when a step that depends on it has failed
void reportLog(const std::string &label, const std::string &path) {
    std::istringstream lines(readFile(path));
    std::string line;
    for (int shown = 0; std::getline(lines, line) && shown < 60; ++shown) testDiag("%s | %s", label.c_str(), line.c_str());
}

// The identifier of the newest certificate with the given common name
std::string certificateId(const std::string &database, const std::string &issuer, const std::string &name) {
    char cert_id[64];
    snprintf(cert_id, sizeof(cert_id), "%s:%020llu", issuer.substr(0, 8).c_str(),
             static_cast<unsigned long long>(
                 scalar(database, "SELECT serial FROM certs WHERE CN = ?1 ORDER BY created_date DESC LIMIT 1", name)));
    return cert_id;
}

// The value of one variable in an environment, or an empty string
std::string setting(const std::vector<std::string> &environment, const std::string &variable) {
    for (const auto &entry : environment)
        if (entry.compare(0, variable.size() + 1, variable + "=") == 0) return entry.substr(variable.size() + 1);
    return {};
}

// True when the operation fails with an error the server sent, not a timeout or a local failure
template <typename Operation>
bool remoteError(Operation operation) {
    try {
        operation();
    } catch (const pvxs::client::RemoteError &) {
        return true;
    } catch (const std::exception &error) {
        testDiag("%s", error.what());
    }
    return false;
}

void requireExecutable(const std::string &path) {
    if (access(path.c_str(), X_OK) != 0)
        testAbort("%s is not an executable program (%s). Run this test from test/O.<architecture>.", path.c_str(),
                  strerror(errno));
}

}  // namespace

MAIN(testrenewal) {
    const char *arch = std::getenv("EPICS_HOST_ARCH");
    if (!arch) {
        testAbort("EPICS_HOST_ARCH is not set, so the paths to pvacms and authnstd cannot be worked out");
        return 1;
    }
    const std::string bin = std::string("../../bin/") + arch + "/";
    const std::string pvacms_program = bin + "pvacms", authnstd = bin + "authnstd", pvxcert = bin + "pvxcert";
    requireExecutable(pvacms_program);
    requireExecutable(authnstd);
    requireExecutable(pvxcert);

    char work_template[] = "/tmp/pvacms-renewal-XXXXXX";
    if (!mkdtemp(work_template)) testAbort("could not create a scratch directory: %s", strerror(errno));
    const std::string work(work_template);
    const std::string database = work + "/certs.db";
    const std::string name = "renewal";

    testPlan(25);

    const auto pvacms_port = std::to_string(freePort());
    const auto pvacms_env = isolatedEnvironment({
        "XDG_CONFIG_HOME=" + work + "/pvacms/config",
        "XDG_DATA_HOME=" + work + "/pvacms/data",
        "EPICS_PVAS_SERVER_PORT=" + pvacms_port,
        "EPICS_PVAS_TLS_PORT=" + std::to_string(freePort()),
        "EPICS_PVAS_BROADCAST_PORT=0",
        "EPICS_PVAS_INTF_ADDR_LIST=127.0.0.1",
        "EPICS_PVAS_AUTO_BEACON_ADDR_LIST=NO",
        "EPICS_PVA_AUTO_ADDR_LIST=NO",
        "EPICS_PVA_ADDR_LIST=",
        "EPICS_PVA_NAME_SERVERS=127.0.0.1:" + pvacms_port,
    });
    std::string issuer;
    const auto client_env = [&](const std::string &home) {
        return isolatedEnvironment({
            "XDG_CONFIG_HOME=" + work + "/" + home + "/config",
            "XDG_DATA_HOME=" + work + "/" + home + "/data",
            "EPICS_PVA_AUTH_ISSUER=" + issuer,
            "EPICS_PVA_AUTO_ADDR_LIST=NO",
            "EPICS_PVA_ADDR_LIST=",
            "EPICS_PVA_NAME_SERVERS=127.0.0.1:" + pvacms_port,
            "EPICS_PVAS_SERVER_PORT=" + std::to_string(freePort()),
            "EPICS_PVAS_TLS_PORT=" + std::to_string(freePort()),
            "EPICS_PVAS_BROADCAST_PORT=0",
            "EPICS_PVAS_INTF_ADDR_LIST=127.0.0.1",
            "EPICS_PVAS_AUTO_BEACON_ADDR_LIST=NO",
        });
    };
    // An organization of its own, because the default is the host name, which can be longer than
    // the 64 characters a certificate subject allows
    const std::string organization = "renewal.example.org";
    const std::vector<std::string> request{"-u", "client", "-n", name, "-o", organization, "-t", "1"};
    const auto with = [&request](std::vector<std::string> extra) {
        extra.insert(extra.end(), request.begin(), request.end());
        return extra;
    };
    // Refused as a duplicate subject, not failed for any other reason
    const auto refused = [&](const std::vector<std::string> &arguments, const std::string &home,
                             const std::string &log) {
        const auto path = work + "/" + log;
        return run(authnstd, arguments, client_env(home), path) != 0 &&
               readFile(path).find("Duplicate Certificate Subject") != std::string::npos;
    };

    // Approval is off so the certificate is VALID at once, and custom durations are refused so
    // the requested minute becomes the renew-by date while the certificate lasts much longer.
    auto pvacms = start(pvacms_program, {"-d", database, "--certs-dont-require-approval", "--disallow-custom-durations"},
                        pvacms_env, work + "/pvacms.log");
    if (!testOk(pvacms.waitForText("PVACMS Service Running", 60), "pvacms starts")) {
        if (!pvacms.alive()) testDiag("pvacms exited with code %d", pvacms.code);
        reportLog("pvacms", pvacms.log);
    }
    {
        const std::string banner = readFile(pvacms.log), label = "Issuer SKID";
        const auto line = banner.find(label);
        const auto value = line == std::string::npos ? line : banner.find(": ", line);
        if (value != std::string::npos) issuer = banner.substr(value + 2, banner.find('\n', value) - value - 2);
        testDiag("Issuer: %s", issuer.c_str());
    }

    if (!testOk(run(authnstd, request, client_env("client"), work + "/create.log") == 0,
                "authnstd obtains a certificate"))
        reportLog("authnstd", work + "/create.log");
    const auto created = certificate(database, name);
    const auto now = static_cast<long long>(time(nullptr));
    testOk(created.count == 1 && created.status == kValid, "one VALID certificate is recorded");
    testOk(created.renew_by > now && created.renew_by < created.not_after,
           "the certificate has a renew-by date before it expires");

    dueForHint(database, name);
    const auto daemon_env = client_env("client");
    auto daemon = start(authnstd, with({"-D"}), daemon_env, work + "/daemon.log");
    const bool daemon_renewed = daemon.waitForText("Certificate renewed successfully", kMonitorPass);
    epicsThreadSleep(3.0);  // the status update posted with the renewal reaches the daemon
    testOk(daemon_renewed, "the daemon renews when the renewal hint arrives");
    testOk(daemon.alive(), "the daemon keeps running after renewing");
    const auto renewed = certificate(database, name);
    testOk(renewed.count == 1 && renewed.serial == created.serial, "renewal keeps the certificate and its serial");
    testOk(renewed.renew_by > created.renew_by && renewed.renewal_due == 0,
           "renewal moves the renew-by date later and clears the renewal flag");
    {
        const std::string log = readFile(daemon.log), label = "Cert Config info available on: ";
        const auto at = log.find(label);
        const auto config_pv =
            at == std::string::npos ? std::string() : log.substr(at + label.size(), log.find('\n', at) - at - label.size());
        auto daemon_client = loopbackClient(setting(daemon_env, "EPICS_PVAS_SERVER_PORT"));
        testOk(!config_pv.empty() && remoteError([&] {
                   daemon_client.put(config_pv).set("renew_by", std::string("forged")).exec()->wait(10.0);
               }),
               "a put to the daemon's configuration channel is refused");
    }
    daemon.stop();

    dueForHint(database, name);
    testOk(waitFor([&] { return certificate(database, name).renewal_due != 0; }, kMonitorPass),
           "the renewal hint flags the certificate");
    testOk(refused(request, "other-key", "other-key.log"),
           "a request for the same subject with another key is refused");
    const auto other_key = certificate(database, name);
    testOk(other_key.count == 1 && other_key.renew_by == renewed.renew_by,
           "a request with another key does not renew the certificate");

    // The hint has been sent with no daemon listening, so only the stored flag can reach one now
    auto late_daemon = start(authnstd, with({"-D"}), client_env("client"), work + "/late-daemon.log");
    testOk(late_daemon.waitForText("Certificate renewed successfully", kMonitorPass),
           "a daemon started after the renewal hint renews");
    late_daemon.stop();

    setDate(database, name, "renew_by", static_cast<long long>(time(nullptr)) - 1);
    testOk(waitFor([&] { return certificate(database, name).status == kPendingRenewal; }, kMonitorPass),
           "the certificate becomes PENDING_RENEWAL once its renew-by date passes");
    testOk(run(authnstd, with({"--force"}), client_env("client"), work + "/past-due.log") == 0,
           "renewing a certificate past its renew-by date succeeds");
    const auto past_due = certificate(database, name);
    testOk(past_due.count == 1 && past_due.serial == created.serial && past_due.status == kValid &&
               past_due.renew_by > static_cast<long long>(time(nullptr)),
           "the certificate returns to VALID in place with a new renew-by date");

    // An older certificate with the same subject and key, flagged for renewal, while the newest is not
    const auto later = static_cast<long long>(time(nullptr)) + 3600;
    setDate(database, name, "renew_by", later);
    setDate(database, name, "status_date", static_cast<long long>(time(nullptr)));
    const std::string older_serial = "CASE WHEN serial > 0 THEN serial - 1 ELSE serial + 1 END";
    execute(database,
            "INSERT INTO cert_subject_units (serial, position, value) SELECT " + older_serial
                + ", position, value FROM cert_subject_units WHERE serial = (SELECT serial FROM certs WHERE CN = ?1)",
            name);
    execute(database,
            "INSERT INTO certs (serial, skid, CN, O, OU, C, approved, not_before, not_after, renew_by, renewal_due, "
            "status, status_date, created_date, key_usage, extended_key_usage) SELECT " + older_serial
                + ", skid, CN, O, OU, C, approved, not_before, not_after, renew_by, 1, status, status_date, "
                  "created_date - 100, key_usage, extended_key_usage FROM certs WHERE CN = ?1",
            name);
    testOk(refused(with({"--force"}), "client", "older.log"),
           "a request is refused when only an older certificate with the same key is flagged");
    const std::string older = " FROM certs WHERE CN = ?1 ORDER BY created_date ASC LIMIT 1";
    testOk(scalar(database, "SELECT renewal_due" + older, name) == 1 &&
               scalar(database, "SELECT renew_by" + older, name) == later,
           "the older certificate is not renewed");

    // A flagged certificate whose renew-by date is its expiry has nothing to extend
    const std::string newest = " FROM certs WHERE CN = ?1 ORDER BY created_date DESC LIMIT 1";
    execute(database,
            "UPDATE certs SET renew_by = not_after, renewal_due = 1 WHERE serial = (SELECT serial" + newest + ")",
            name);
    testOk(refused(with({"--force"}), "client", "no-renew-by.log"),
           "a request is refused when the flagged certificate's renew-by date is its expiry");
    testOk(scalar(database, "SELECT renew_by - not_after" + newest, name) == 0 &&
               scalar(database, "SELECT renewal_due" + newest, name) == 1,
           "a certificate whose renew-by date is its expiry is not renewed in place");

    // Renewal would return a certificate past its renew-by date to VALID, so it has to be revocable
    execute(database, "UPDATE certs SET status = 4 WHERE serial = (SELECT serial" + newest + ")", name);
    const std::string cert_id = certificateId(database, issuer, name);
    auto admin_env = client_env("admin");
    admin_env.push_back("EPICS_PVA_TLS_KEYCHAIN=" + work + "/pvacms/config/pva/1.5/admin.p12");
    testOk(run(pvxcert, {"-R", cert_id}, admin_env, work + "/revoke.log") == 0 &&
               scalar(database, "SELECT status" + newest, name) == kRevoked,
           "an administrator can revoke a PENDING_RENEWAL certificate");

    auto client = loopbackClient(pvacms_port);
    const auto view = "CERT:LIST:" + issuer.substr(0, 8) + ":EXPIRING";
    testOk(remoteError([&] { client.put(view).set("timeStamp.userTag", 4242).exec()->wait(10.0); }),
           "a put to a listing view is refused");
    auto unreadable = pvxs::nt::NTURI({pvxs::members::String("type"), pvxs::members::String("name"),
                                       pvxs::members::String("organization"), pvxs::members::String("country")})
                          .call(std::string("std"), std::string("probe"), std::string("probe.example.org"),
                                std::string("US"));
    unreadable["path"] = "CERT:CREATE";
    testOk(remoteError([&] { client.rpc("CERT:CREATE", unreadable).exec()->wait(10.0); }),
           "a creation request without a public key is refused with an error");

    // A revoked certificate is replaced by a new one, whose renew-by date the daemon publishes
    {
        const std::string minted = "renewal-minted";
        const std::vector<std::string> minted_request{"-u", "client", "-n", minted, "-o", organization, "-t", "1"};
        std::vector<std::string> minted_daemon_request{"-D"};
        minted_daemon_request.insert(minted_daemon_request.end(), minted_request.begin(), minted_request.end());
        const auto minted_env = client_env("minted");
        testOk(run(authnstd, minted_request, minted_env, work + "/minted-create.log") == 0,
               "authnstd obtains a second certificate");
        auto minted_daemon = start(authnstd, minted_daemon_request, minted_env, work + "/minted-daemon.log");
        const std::string label = "Cert Config info available on: ";
        minted_daemon.waitForText(label, 30);
        const std::string log = readFile(minted_daemon.log);
        const auto at = log.find(label);
        const auto config_pv =
            at == std::string::npos ? std::string() : log.substr(at + label.size(), log.find('\n', at) - at - label.size());
        run(pvxcert, {"-R", certificateId(database, issuer, minted)}, admin_env, work + "/minted-revoke.log");
        minted_daemon.waitForText("Certificate identifier", kMonitorPass);
        std::string published;
        if (!config_pv.empty()) {
            try {
                auto minted_client = loopbackClient(setting(minted_env, "EPICS_PVAS_SERVER_PORT"));
                published = minted_client.get(config_pv).exec()->wait(10.0)["renew_by"].as<std::string>();
            } catch (const std::exception &error) {
                testDiag("%s", error.what());
            }
        }
        testOk(!config_pv.empty() && !published.empty(),
               "after its certificate is revoked the daemon publishes the new renew-by date (\"%s\")",
               published.c_str());
        minted_daemon.stop();
    }

    pvacms.stop();
    const int failures = testDone();
    if (failures) {
        testDiag("Logs kept in %s", work.c_str());
        return failures;
    }
    const std::string remove = "rm -rf '" + work + "'";
    if (std::system(remove.c_str()) != 0) testDiag("could not remove %s", work.c_str());
    return 0;
}

#else

MAIN(testrenewal) {
    testPlan(1);
#ifdef UNIX
    testSkip(1, "pvacms needs an EPICS Base that reads METHOD and AUTHORITY access security rules");
#else
    testSkip(1, "Starting pvacms and authnstd needs Unix process control");
#endif
    return testDone();
}

#endif
