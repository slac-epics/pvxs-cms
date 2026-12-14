# PVACMS — PVAccess Certificate Management Service

PVACMS is a Certificate Authority for EPICS PVAccess.  It handles certificate
provisioning, online certificate status (OCSP-like over PVA), revocation,
approval workflows, and renewal.

## Building

PVACMS is conditionally compiled via the `PVXS_ENABLE_PVACMS` macro in
`src/Makefile` (default: `YES` for native builds, `NO` for cross-compilation).

**Dependencies**: EPICS Base, pvxs, SQLite3, OpenSSL.

```sh
make            # from repo root
make -C src     # executable only
```

The executable is installed to `bin/<arch>/pvacms`.

## Quick Start

```sh
pvacms
```

On first run PVACMS creates all required artifacts with default paths: CA
keychain, service keychain, admin keychain, SQLite database, and access control
file.

For development or testing, skip the approval workflow:

```sh
pvacms --certs-dont-require-approval
```

Print version and exit:

```sh
pvacms -V
```

## Runtime Artifacts

All default paths follow the XDG Base Directory Specification.
`XDG_CONFIG_HOME` defaults to `~/.config`; `XDG_DATA_HOME` defaults to
`~/.local/share`.

| Artifact | Default Path | CLI Flag | Env Var |
|----------|-------------|----------|---------|
| Certificate DB | `${XDG_DATA_HOME}/pva/1.5/certs.db` | `-d, --cert-db` | `EPICS_PVACMS_DB` |
| CA Keychain | `${XDG_CONFIG_HOME}/pva/1.5/cert_auth.p12` | `-c, --cert-auth-keychain` | `EPICS_CERT_AUTH_TLS_KEYCHAIN` |
| Service Keychain | `${XDG_CONFIG_HOME}/pva/1.5/pvacms.p12` | `-p, --pvacms-keychain` | `EPICS_PVACMS_TLS_KEYCHAIN` |
| Admin Keychain | `${XDG_CONFIG_HOME}/pva/1.5/admin.p12` | `-a, --admin-keychain` | `EPICS_ADMIN_TLS_KEYCHAIN` |
| Access Control File | `${XDG_CONFIG_HOME}/pva/1.5/pvacms.acf` | `--acf` | `EPICS_PVACMS_ACF` |

A password for each keychain can be supplied by appending `;<password>` to the
keychain path (e.g. `EPICS_CERT_AUTH_TLS_KEYCHAIN=/path/cert_auth.p12;secret`),
or via the corresponding `--*-keychain-pwd` command line option.

## PV Interface

The default PV prefix is `CERT`, configurable with `--cert-pv-prefix`.

### Certificate Operations

| PV Name | Type | Description |
|---------|------|-------------|
| `CERT:CREATE[:<issuer_id>]` | RPC | Submit a Certificate Creation Request (CCR) |
| `CERT:STATUS:<issuer_id>:<serial>` | Monitor / Put | Per-certificate status (wildcard listener) |
| `CERT:ROOT[:<issuer_id>]` | Get | CA root certificate |
| `CERT:ISSUER[:<issuer_id>]` | Get | Issuer (intermediate) certificate |

## Certificate Lifecycle

| State | Description |
|-------|-------------|
| `PENDING_APPROVAL` | Awaiting admin approval (standard auth only) |
| `PENDING` | Approved; waiting for validity start date |
| `VALID` | Active certificate |
| `PENDING_RENEWAL` | Renewal deadline passed; certificate invalid until renewed |
| `EXPIRED` | Past validity end date |
| `REVOKED` | Permanently revoked (irreversible) |

## Authentication Methods

PVACMS supports pluggable authentication for CCR verification.

| Method | Auto-Approved | Configuration |
|--------|--------------|---------------|
| Standard | No | Default; identity is hostname + username |
| Kerberos | Yes | `EPICS_AUTH_KRB_REALM`, `EPICS_AUTH_KRB_VALIDATOR_SERVICE` |
| LDAP | Yes | `EPICS_AUTH_LDAP_HOST`, `EPICS_AUTH_LDAP_PORT` |

Standard-auth certificates require explicit admin approval via the status PV.
Kerberos and LDAP certificates are auto-approved because the identity is
validated by the external authentication infrastructure.

## Configuration Reference

All flags can also be set via the listed environment variable.  CLI flags take
precedence.

### Certificate Validity

Duration format: `1y 2M 3w 4d 5h 6m 7s` (components are optional).

| Flag | Env Var | Default | Description |
|------|---------|---------|-------------|
| `--cert_validity` | `EPICS_PVACMS_CERT_VALIDITY` | — | Default duration for all cert types |
| `--cert_validity-client` | `EPICS_PVACMS_CERT_VALIDITY_CLIENT` | `6M` | Client certificate duration |
| `--cert_validity-server` | `EPICS_PVACMS_CERT_VALIDITY_SERVER` | `6M` | Server certificate duration |
| `--cert_validity-ioc` | `EPICS_PVACMS_CERT_VALIDITY_IOC` | `6M` | IOC certificate duration |
| `--disallow-custom-durations` | `EPICS_PVACMS_DISALLOW_CUSTOM_DURATION` | `NO` | Reject client-requested durations |

### Approval

| Flag | Env Var | Default |
|------|---------|---------|
| `--certs-dont-require-approval` | `EPICS_PVACMS_REQUIRE_APPROVAL` | `YES` (approval required) |
| `--client-dont-require-approval` | `EPICS_PVACMS_REQUIRE_CLIENT_APPROVAL` | `YES` |
| `--server-dont-require-approval` | `EPICS_PVACMS_REQUIRE_SERVER_APPROVAL` | `YES` |
| `--ioc-dont-require-approval` | `EPICS_PVACMS_REQUIRE_IOC_APPROVAL` | `YES` |

### Status Monitoring

| Flag | Env Var | Default | Description |
|------|---------|---------|-------------|
| `--status-validity-mins` | `EPICS_PVACMS_CERT_STATUS_VALIDITY_MINS` | `30` | Status response validity (minutes) |
| `--status-monitoring-enabled` | `EPICS_PVACMS_CERTS_REQUIRE_SUBSCRIPTION` | `DEFAULT` | Require status subscription (`YES` / `NO` / `DEFAULT`) |

### CA Identity

| Flag | Env Var | Default |
|------|---------|---------|
| `--cert-auth-name` | `EPICS_CERT_AUTH_NAME` | `EPICS Root Certificate Authority` |
| `--cert-auth-org` | `EPICS_CERT_AUTH_ORGANIZATION` | `certs.epics.org` |
| `--cert-auth-org-unit` | `EPICS_CERT_AUTH_ORGANIZATIONAL_UNIT` | `EPICS Certificate Authority` |
| `--cert-auth-country` | `EPICS_CERT_AUTH_COUNTRY` | `US` |

## Access Control

PVACMS uses an EPICS Access Control File (ACF) to restrict operations.  The
default ACF defines one access security group, `DEFAULT`:

| Operation | Default Access |
|-----------|---------------|
| Certificate creation requests | Open |
| Certificate approval and revocation | Admin only |

## Version

Current version: **1.1.0** (`configure/CONFIG_PVACMS_VERSION`).
