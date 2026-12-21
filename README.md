<h1 align="center">KLLDAP - Light LDAP with an integrated Kerberos KDC</h1>

> [!NOTE]
> 0.8.6 is the first official public release of the 0.8.x line. It brings together everything added in 0.8.0 to 0.8.5, which were never officially released, and the 0.8.6 polish, speed and hardening work. Release binaries and Docker images are published with it ([Quick start](#quick-start)).

<p align="center">
  <a href="https://github.com/Aelieth/klldap/actions/workflows/rust.yml?query=branch%3A0.8.6">
    <img src="https://github.com/Aelieth/klldap/actions/workflows/rust.yml/badge.svg?branch=0.8.6" alt="Build"/>
  </a>
  <a href="https://github.com/Aelieth/klldap/actions/workflows/gate.yml?query=branch%3A0.8.6">
    <img src="https://github.com/Aelieth/klldap/actions/workflows/gate.yml/badge.svg?branch=0.8.6" alt="Gate"/>
  </a>
</p>

<p align="center"><b>One place to manage the people, groups and passwords of a home lab or small office,<br>
for LDAP logins and Kerberos single sign-on alike.</b></p>

<p align="center">
  <img src="docs/images/users.webp" alt="The Users list across all OUs: user ID, OU, email, display, first and last name, and creation date, with a key for users who have a Kerberos principal and a code icon for those with two-factor on." width="80%"/>
</p>

**Contents:** [What it is](#what-it-is) · [Since 0.7.2](#since-072-the-08x-line) · [What 0.8.6 brings](#what-086-brings) · [Speed and size](#speed-and-size) · [Tested, and tested again](#tested-and-tested-again) · [Get 0.8.6](#get-086) · [Quick start](#quick-start) · [Usage](#usage) · [Client configuration](#client-configuration) · [Configuration](#configuration) · [Limits](#limits) · [Documentation](#documentation)

## What it is

KLLDAP is a hard fork of [LLDAP](https://github.com/lldap/lldap), the light LDAP server. It keeps what makes LLDAP pleasant: a small server, a clear web page, and SQLite or a database server behind it. It adds what a home lab with Linux machines soon asks for.

**The biggest difference is a Kerberos realm built into the server,** by its own KDC, kerber-rust. A user's password works for LDAP, for the web page, and for `kinit` and single sign-on, and you manage it once.

### What KLLDAP adds over LLDAP

| | LLDAP v0.6.4 | KLLDAP |
|---|---|---|
| Users, groups, web page, GraphQL API | yes | yes |
| **Kerberos KDC and kadmin, built in** ([docs/kerberos.md](docs/kerberos.md)) | no | yes, with principals that follow the users |
| **Browsing the whole directory with directory clients,** as strict as Apache Directory Studio | no (partial attributes only) | yes: the root DSE, the subschema, OUs, users and groups, with `*` and `+` answered as the standard has it |
| Writes over LDAP | add, delete and password changes | add, modify and delete |
| POSIX accounts for SSSD and PAM (`uidNumber`, `gidNumber`, shell, home) | as custom attributes, by hand | built in, numbered automatically if you like |
| Organizational units, with a policy per OU: password length, lockout, login hours, allowed networks, inactivity ([docs/policies.md](docs/policies.md)) | only `ou=people` and `ou=groups` | yes |
| Two-factor sign-in (TOTP), for everyone or per OU ([docs/mfa.md](docs/mfa.md)) | no | yes |
| Keycloak federation set up from the web page | no (Keycloak reads it as any LDAP server) | yes, with Kerberos single sign-on |
| An event log of sign-ins, changes and refusals ([docs/logging.md](docs/logging.md)) | no | yes |
| StartTLS, and TLS required for binds and password changes (optional) | LDAPS | yes |
| A sudo rule for SSSD clients, from the `lldap_sudohost` group | no | yes |

<p align="center">
  <img src="docs/images/policies.webp" alt="The Policies page: the OU tree with each OU's policy, staff selected with its staff-policy, and staff's effective rules, each shown with where it comes from: its own policy, the root, or the default." width="80%"/>
</p>

> [!NOTE]
> KLLDAP is a bit larger than LLDAP because it carries kerber-rust (the built-in Kerberos KDC) and the features above — built-in TOTP MFA, per-OU policies, event logging, POSIX numbering, and full LDAP directory browsing and writes. Even if you never turn Kerberos on, MFA, per-OU policies, and logging give KLLDAP strong reasons to stand on its own above LLDAP.

## Since 0.7.2: the 0.8.x line

0.7.2 is the last release before this one. 0.7.4, 0.7.5 and 0.7.6 were never released, and 0.8.0 to 0.8.5 were pre-releases or code releases with no official builds. 0.8.6 is the first official public release of the line, so what those builds added is listed here, by theme.

| Area | What the 0.8.x line added | From |
|---|---|---|
| **Kerberos KDC** | kerber-rust, a Rust KDC and kadmin, runs inside the server: no separate MIT `krb5kdc` or `kadmind`. Only AES key types are accepted. | 0.8.0 |
| **Kerberos page** | An admin page for the realm: its state and settings, host and service principals with their keytabs (add, rotate, suspend, remove), and who may administer the realm with kadmin. | 0.8.3, 0.8.6 |
| **kpasswd** | Password changes with the Kerberos password protocol, on by default (port 464 outside the container). | 0.8.5 |
| **Kerberos devices and Keycloak** | Devices and Keycloak can have several host names, with one keytab for all of them. Keycloak trusts the system's certificate store, and `accountEnabled` shows a disabled user as disabled in Keycloak. | 0.8.5 |
| **When the realm cannot open** | By default the server keeps serving the directory to everyone, with Kerberos closed. `admin-only` keeps the old behaviour. | 0.8.2 |
| **Two-factor sign-in (TOTP)** | For everyone or per OU (`enable-mfa`), checked at every door: LDAP, the web page and kinit. Enrolling or resetting a factor takes a fresh password proof. | 0.7.5, 0.8.1, 0.8.3 |
| **Code at kinit** | A user can choose to give the code at kinit itself: the password gives a short ticket good only as armor, and the code gives the real ticket. | 0.8.2 |
| **OU policies** | Password length, lockout, login hours, allowed networks, inactivity and two-factor, one policy per OU with inheritance. 0.8.5 adds `slow-source`, which slows a failing source instead of locking the user. | 0.7.6, 0.8.1, 0.8.5 |
| **Event log** | Sign-ins, binds, changes and refusals in the database, with floods counted together, readable by admins. | 0.7.5 |
| **Sessions** | A new password ends the user's web sessions, a logout ends them on every device, and rights follow group changes at once. A bound LDAP connection is refused after its user's password changes or the user is disabled. | 0.8.4, 0.8.5 |
| **TLS** | StartTLS on the LDAP port, and `require_tls_for_bind` to refuse a bind or password change made without TLS. LDAPS offers post-quantum key exchange. | 0.8.4, 0.8.6 |
| **LDAP** | Paged searches page, and a search stops at its size limit. Group members can be read with the attribute-scoped query (ASQ) that SSSD uses. Date, substring and custom-attribute filters work on all four databases. | 0.8.4, 0.8.5 |
| **sudo** | Members of `lldap_sudohost` are served one sudo rule for SSSD clients. | 0.8.4 |
| **POSIX** | Automatic `uidNumber` and `gidNumber` are never given twice, even after a delete. | 0.8.5 |
| **Network and databases** | The LDAP and web ports listen on IPv6 as well as IPv4 by default. MySQL and MariaDB are tested. SQLite writes every change so that it survives a power loss. | 0.8.0, 0.8.4 |
| **License and platforms** | GPL-3.0-only, as LLDAP. 64-bit only (x86_64 and arm64). | 0.8.0 |

An upgrade from 0.7.2 follows [Upgrading from 0.7.2](docs/kerberos.md#upgrading-from-072).

## What 0.8.6 brings

| Area | In 0.8.6 |
|---|---|
| **Tables** | Every table pages at 25, 50 or 100 rows and searches the whole list. Columns can be resized by dragging, and the browser remembers them. |
| **Pages** | Every admin page has one layout. One OU picker is used everywhere an OU is chosen, and the user and group pages put their sections under tabs. |
| **Settings** | Kerberos and Keycloak settings are edited on their pages and kept in the database. |
| **Directory clients** | LDAP answers follow the standard more closely, so the whole directory can be browsed with strict clients such as Apache Directory Studio. |
| **Speed and size** | Listing and lookups are much faster on a large directory, and the image is smaller than 0.8.5's ([below](#speed-and-size)). |
| **Errors** | Error messages are short and plain, so you can quote them when you ask for help. |
| **Hosts** | The first pieces for [nfs-klldap-host](https://github.com/Aelieth/nfs-klldap-host): a host can check in, and ask whether the directory changed. |

The full list is in the [changelog](CHANGELOG.md).

## Speed and size

### Since 0.8.5

| | 0.8.5 | 0.8.6 | Gain |
|---|---|---|---|
| List 10,001 users | 111.6 s | 0.21 s | about 520× faster |
| List 1,001 users | 1.08 s | 20 ms | about 54× faster |
| Peak memory of the large listing | 222 MiB | 125 MiB | about 100 MiB less |
| Find a user by `uidNumber` (10,000 users) | 10.4 ms | 0.22 ms | about 47× faster |
| Find a group by `gidNumber` (10,000 users) | 4.5 ms | 0.25 ms | about 18× faster |
| Image | 277 MiB | 238 MiB | 39 MiB smaller |
| Server binary | 47 MiB | 38 MiB | 9.5 MiB smaller |

The first start after the upgrade adds eleven indexes, so it takes longer on a large database.

### KLLDAP 0.8.6 against LLDAP v0.6.4, 10,000 users

Measured on 12-17, one machine, one server at a time, on SQLite and PostgreSQL.

| | KLLDAP 0.8.6 | LLDAP v0.6.4 | Difference |
|---|---|---|---|
| **Reads** | | | |
| Find a user by `uid` over LDAP | 0.3 ms | 42 ms | **about 140× faster** |
| Lookups in 30 s, 8 connections (SQLite) | 213,607 | 5,689 | **about 37× as many** |
| List all groups (SQLite) | 0.13 s | 0.42 s | about 3× faster |
| The web page's user list (SQLite) | 0.48 s | 0.69 s | about 1.4× faster |
| **Sign-ins** | | | |
| Binds per second, 8 connections | 124 to 134 | 20.5 | **about 6× as many** |
| One bind (the password check) | 34 ms | 50 ms | about a third faster |
| **Writes** | | | |
| Create, change and delete a user on the web (PostgreSQL) | 24 ms | 24 ms | the same |
| The same on SQLite | 103 ms | 82 ms | about a quarter slower |
| **Size and memory** | | | |
| Image | 238 MiB | 92 MiB | about 2.6× larger |
| Server binary | 37.6 MiB | 27.9 MiB | about a third larger |
| Memory at rest | 27 to 30 MiB | 17 to 19 MiB | larger |
| Memory after heavy load | 110 to 262 MiB | 19 to 26 MiB | larger |

> [!NOTE]
> **Why KLLDAP is larger**
> - It carries **kerber-rust, its Kerberos KDC**, and the features LLDAP does not have.
> - Most of the memory after heavy load comes from **checking passwords in parallel**: each check uses Argon2 with 50 MiB of memory. That is also why binds are about six times faster under load.
> - Writes on SQLite are slower because KLLDAP asks SQLite to **make every write durable at once**.
> - In a **5.6-hour soak** with Kerberos on and steady sign-ins, the server's memory stayed between **37 and 44 MiB**.

## Tested, and tested again

0.8.6 spent more time being tested than written.

| Test | What it covered | Result |
|---|---|---|
| **The gate** | About 1,250 end-to-end checks across LDAP, the GraphQL API, the web pages and the Kerberos realm, on SQLite, PostgreSQL, MySQL and MariaDB | Must pass before anything is pushed |
| **Full-stack stress test** | Odd and hostile input on the pages, the API and LDAP: stacked OU policies, double submits, names 10,000 characters long, injection characters, races between two tabs | Found and fixed, among others: a user left half-made when a password was refused, an LDAP add that answered an error but still created the entry, a `uidNumber` of 0 (root) being accepted, and messages nobody could quote |
| **Directory clients** | A walk of the directory from the root DSE to the leaves, for clients as strict as Apache Directory Studio | The `+` search, the principal filter, the subschema and custom attributes corrected |
| **Soak** | 22-hour soak on the 12-17 candidate, plus a 5.6-hour mini-soak on the final code (101,084 binds) | No errors, no login failures; memory 37 to 44 MiB |
| **Mini-soak on the final tip** | 5.6 hours with Kerberos on and steady sign-ins | 101,084 binds, none failed or busy; memory 37 to 44 MiB |
| **Security checks** | LDAPS with the post-quantum hybrid group and the classic group; a ten-minute fuzz smoke of the LDAP and Kerberos parsers | Passed |
| **Side by side with LLDAP** | Upstream LLDAP v0.6.4, 10,000 users | [The table above](#klldap-086-against-lldap-v064-10000-users) |

<a id="get-086"></a>

## Quick start

1. **Get the image.** Use the published image, or build it yourself:

   | | Standard | Rootless |
   |---|---|---|
   | **Published image** | `docker pull aelieth/klldap:0.8.6` | `docker pull aelieth/klldap:0.8.6-rootless` |
   | **Build from this repository** | `docker build --build-arg VERSION=0.8.6 --tag aelieth/klldap:0.8.6 .` | `docker build --target rootless --build-arg VERSION=0.8.6 --tag aelieth/klldap:0.8.6-rootless .` |

   Both images are for amd64 and arm64; the arm64 image is built under emulation and not tested by us. `VERSION=0.8.6` sets the image's `version` label (`dev` without it).
2. **Configure and start it:** take the `docker compose` example in [docs/install.md](docs/install.md#with-docker), set your own secrets and base DN, and start it.
3. **Sign in:** open `http://localhost:17170` as `admin`. LDAP is on port 3890, and Kerberos on 88.

| Coming from | Follow |
|---|---|
| LLDAP 0.6 | [Migration guide](docs/migration_guides/v0.7-from-lldap.md): an existing database moves with its data |
| KLLDAP 0.7.2 | [Upgrading from 0.7.2](docs/kerberos.md#upgrading-from-072), before the first 0.8.6 start. Until then, 0.8.6 stops at its start and changes nothing in the database or the Kerberos files |
| A host, without Docker | The release tarball, `lldap-x86_64-glibc-v0.8.6.tar.gz` or `lldap-aarch64-glibc-v0.8.6.tar.gz`, in [docs/install.md](docs/install.md#install-from-the-release-tarball) |

<p align="center">
  <img src="docs/images/user.webp" alt="A user's page: account enabled, sign-in not locked, the password's date, two-factor on, Kerberos synced with the principal's name, then the user's details." width="48%"/>
  <img src="docs/images/kerberos.webp" alt="The Kerberos overview: the built-in realm's state and listeners, its ticket settings, the principal counts and the latest changes." width="48%"/>
</p>

## Usage

| | |
|---|---|
| **Web page** | Creates users and groups, sets passwords, assigns OUs and POSIX numbers, and configures Keycloak federation. Users can change their own details and password. |
| **GraphQL API** | Everything the page does is also available over the GraphQL API. |
| **Command line** | The community CLI [Zepmann/lldap-cli](https://github.com/Zepmann/lldap-cli) works unmodified; [scripts/bootstrap.sh](scripts/bootstrap.sh) enforces users, groups and attributes from files. See [docs/scripting.md](docs/scripting.md). |
| **Kerberos** | The realm is derived from the base DN (`dc=example,dc=com` → `EXAMPLE.COM`). Users with `kerberosSync` on get a principal whenever their password is set, and it is disabled while they are in `lldap_disabled`. |
| **Kerberos page** | Edits the realm's ticket lifetimes, key types and listener addresses (saved to the database for the next realm start), adds hosts and services and hands each its keytab once, rotates, suspends and removes them, and shows and changes who may administer the realm with kadmin. See [docs/kerberos.md](docs/kerberos.md#the-kerberos-page). |
| **Directory clients** | The whole directory can be browsed with LDAP clients as strict as Apache Directory Studio, and users and groups added, modified, and deleted over LDAP (renames and custom attributes are edited on the web page or over GraphQL): see [Client configuration](#client-configuration). |

## Client configuration

The LDAP layout is LLDAP's:

| Entry | DN |
|---|---|
| Users | under `ou=people`: `uid=bob,ou=people,dc=example,dc=com` |
| Groups | under `ou=groups`: `cn=family,ou=groups,dc=example,dc=com` |
| Custom OUs | siblings of those, or one level below any OU: `ou=lab,dc=example,dc=com`, `ou=team,ou=lab,dc=example,dc=com` |
| Admin bind DN | `uid=admin,ou=people,dc=example,dc=com` (`ldap_user_dn`) |

- **The whole directory can be browsed with directory clients, as strict as Apache Directory Studio,** not only changed over LDAP: the root DSE, the subschema, the OUs, users and groups.
- `memberOf` filters work, and groups carry `member`, `uniqueMember` and `memberUid`.
- Users and groups also carry the `posixAccount` / `posixGroup` classes and attributes, so `ldap_schema = rfc2307` or `rfc2307bis` clients such as SSSD work without mapping.
- LDAP writes: add, modify and delete users and groups, and change passwords and standard attributes (renames and custom attributes are edited on the web page or over GraphQL).
- `lldap_admin` grants admin rights; integrations should bind as a member of `lldap_strict_readonly` or `lldap_password_manager` instead.

> [!IMPORTANT]
> Since 0.8.6, a search for `*`, or with no attribute list, returns ordinary attributes only. Ask for operational attributes by name or with `+`.

**Guides:** [SSSD + Kerberos + Keycloak](docs/SSSD_LDAP_Kerberos_Setup_Guide.md) · [POSIX identities](docs/posix-clients.md) · [PAM/nslcd](example_configs/pam/README.md) · per-service samples in [example_configs](example_configs/README.md)

## Configuration

Configuration comes from `/data/lldap_config.toml` ([template](lldap_config.docker_template.toml)) and environment variables prefixed `LLDAP_`; nested keys use `__` (`LLDAP_SMTP_OPTIONS__SERVER`). Any value can be read from a file instead by appending `_FILE` to the variable name (`LLDAP_JWT_SECRET_FILE=/run/secrets/jwt`).

**Required, and the server key**

| Variable | Default | Description |
|---|---|---|
| `LLDAP_JWT_SECRET` | required | Secret signing the web sessions |
| `LLDAP_LDAP_USER_PASS` | required | Initial admin password (only used at first start) |
| `LLDAP_KEY_SEED` / `LLDAP_KEY_FILE` | template seed / `server_key` (in `/app`, not persisted) | Server private key for password storage: set your own seed, or a key file under `/data`; never lose it |

**Directory and database**

| Variable | Default | Description |
|---|---|---|
| `LLDAP_LDAP_BASE_DN` | `dc=example,dc=com` | Base DN; also derives the Kerberos realm and domain |
| `LLDAP_LDAP_USER_DN` / `LLDAP_LDAP_USER_EMAIL` | `admin` / empty | Admin username and email |
| `LLDAP_DATABASE_URL` | `sqlite:////data/users.db?mode=rwc` | SQLite, PostgreSQL or MySQL/MariaDB URL |
| `LLDAP_DATABASE_MAX_CONNECTIONS` | `1` on SQLite, `5` otherwise | Database pool size; SQLite takes one connection only |
| `LLDAP_WORKERS` | `1` | Workers answering LDAP and HTTP; see the FAQ on how many requests a server answers |

**Listeners, logging and admin resets**

| Variable | Default | Description |
|---|---|---|
| `LLDAP_LDAP_HOST` / `LLDAP_LDAP_PORT` | `::` / `3890` | LDAP listener (IPv6 and IPv4) |
| `LLDAP_HTTP_HOST` / `LLDAP_HTTP_PORT` | `::` / `17170` | Web UI and API listener (IPv6 and IPv4) |
| `LLDAP_HTTP_URL` | `http://localhost` | Public URL, used to build password-reset links |
| `LLDAP_VERBOSE` | `false` | Debug logging (`LLDAP_RAW_LOG=1` adds a plain-text log layer) |
| `LLDAP_IGNORED_USER_ATTRIBUTES` / `LLDAP_IGNORED_GROUP_ATTRIBUTES` | `[]` | Requested attributes to drop silently |
| `LLDAP_FORCE_LDAP_USER_PASS_RESET` | `false` | Reset the admin password from `LLDAP_LDAP_USER_PASS` (`true` once, `always`) |
| `LLDAP_FORCE_UPDATE_PRIVATE_KEY` | `false` | Accept a changed private key (invalidates every password) |
| `LLDAP_HEALTHCHECK_OPTIONS__HTTP_HOST` / `__LDAP_HOST` | `localhost` | What `lldap healthcheck` probes |

**TLS: LDAPS and StartTLS**

| Variable | Default | Description |
|---|---|---|
| `LLDAP_LDAPS_OPTIONS__ENABLED` / `__PORT` / `__CERT_FILE` / `__KEY_FILE` | `false` / `6360` | LDAPS |
| `LLDAP_LDAPS_OPTIONS__STARTTLS_ENABLED` / `__REQUIRE_TLS_FOR_BIND` | `false` / `false` | StartTLS on the LDAP port, with the LDAPS certificate and key; refuse a bind or a password write made without TLS (only while LDAPS or StartTLS is on) |

**Two-factor, policies and proxies**

| Variable | Default | Description |
|---|---|---|
| `LLDAP_ENABLE_MFA` | unset | TOTP second factor for every user, overriding the OUs' `enable-mfa`: `off`, `enabled` for users who enroll, `always` for everyone (0.8.0's `false` / `true` still work; `lldap_mfa_disabled` members exempt). Unset, each OU's policy decides. See [docs/mfa.md](docs/mfa.md) |
| `LLDAP_LOGIN_HOURS_TIMEZONE` | `UTC` | The zone the OUs' `login-hours` windows are read in: an IANA name (`America/Chicago`) read once at start from the system's zone files; an unknown name refuses the start. See [docs/policies.md](docs/policies.md#configuration) |
| `LLDAP_TRUSTED_PROXIES` | empty | The reverse proxies whose `X-Forwarded-For` the OUs' `allowed-networks` believe, as one string of comma-separated CIDRs; empty, the header is never read for a decision. See [docs/allowed-networks.md](docs/allowed-networks.md#whose-address) |

**Password-reset mail (SMTP)**

| Variable | Default | Description |
|---|---|---|
| `LLDAP_SMTP_OPTIONS__ENABLE_PASSWORD_RESET`, `__SERVER`, `__PORT`, `__SMTP_ENCRYPTION`, `__USER`, `__PASSWORD`, `__FROM`, `__REPLY_TO`, `__TLS_ROOT_CERT_FILE` | off | Password-reset mail. `__TLS_ROOT_CERT_FILE` is an optional PEM of the CA that signed the SMTP server |
| `LLDAP_SMTP_OPTIONS__RESET_REQUEST_INTERVAL_SECONDS` | `300` | A user's reset request sends mail at most once in this many seconds, and never while a reset link of theirs is still open (10 minutes). A request inside the interval answers as one that sent mail, stores nothing, and is logged once an interval (`inside the reset interval: no token, no mail`). `0` turns this off |
| `LLDAP_LOG_OPTIONS__PERSIST` / `__RETENTION_DAYS` / `__MAX_ENTRIES` / `__BIND_COALESCE_SECONDS` | `true` / `30` / `50000` / `300` | Persistent event log (logins, binds, directory changes, denials) in the `logs` table, see [docs/logging.md](docs/logging.md); `0` removes an age or size limit; the trim also runs with `PERSIST=false`; repeated successful binds are stored once per coalescing window (`0` stores all) |

**Kerberos**

| Variable | Default | Description |
|---|---|---|
| `LLDAP_KERBEROS_OPTIONS__ENABLED` / `__REALM` / `__TICKET_LIFETIME` / `__RENEW_LIFETIME` / `__FORWARDABLE` / `__CLIENT_CASE_FOLD` / `__SUPPORTED_ENCTYPES` | `true` / from the base DN / `24h` / `7d` / `true` / `true` / `aes256-cts-hmac-sha1-96` | Kerberos inside the server. `enabled` defaults to true; set it to `false` to run without a realm. Lifetimes take a Kerberos duration (`24h`, `7d`, `36000s`) or a bare number of seconds (`36000`), quoted or not; `ticket_lifetime` must be more than `10m`. Lifetimes, `forwardable`, `supported_enctypes` and listener addresses follow the config file and environment until saved on the Kerberos page; from then on the database's values apply at the realm's next start. When enabled, the healthcheck of a ready realm also requires the KDC, and `client_case_fold` defaults to true. See [docs/kerberos.md](docs/kerberos.md) |
| `LLDAP_KERBEROS_OPTIONS__ON_REALM_FAILURE` | `directory-only` | What a server goes on serving when its Kerberos realm does not open at start. `directory-only`: the directory to everyone as configured, with the KDC and kadmin closed and every change that needs a principal refused; `/health` answers 200 and `lldap healthcheck --kerberos` fails. `admin-only`: loopback only, admins only. **The default changed in 0.8.2** (until 0.8.1 it was what `admin-only` is). See [docs/kerberos.md](docs/kerberos.md#when-the-realm-cannot-open) |
| `LLDAP_KERBEROS_OPTIONS__MFA_PROOF_WINDOW` / `__MFA_PROOF_SAME_ADDRESS` | unset / unset | How long a sign-in with password and code at a directory door opens kinit for a user who must give a second factor, and whether the kinit must come from that sign-in's address. `0` opens no window. Unset, each OU's `mfa-proof-window-seconds` (default `600`) and `mfa-proof-address` (default `any-address`) decide; set, they override every OU. See [docs/kerberos.md](docs/kerberos.md#a-second-factor-and-kinit) |
| `LLDAP_KERBEROS_OPTIONS__KDC_HOST` / `__KDC_PORT` / `__KADMIN_HOST` / `__KADMIN_PORT` / `__ENABLE_KPASSWD` / `__KPASSWD_HOST` / `__KPASSWD_PORT` / `__DATA_DIR` / `__ADMIN_KEYTAB` / `__CLIENT_CONFIG` / `__KADMIN_ACL` | `0.0.0.0` / `1088` / `127.0.0.1` / `1749` / `true` / `0.0.0.0` / `1464` / `krb5kdc` / `kadm5.keytab` / `krb5.conf` / none | KDC, kadmin and kpasswd listeners, the database directory, the admin keytab and the client config. The image sets the three paths to `/var/kerberos/krb5kdc`, `/data/kadm5.keytab` and `/data/krb5.conf`. `KADMIN_ACL` is read until kadmin rights are saved on the Kerberos page; then the database's are used. |

**Keycloak, container user and command line**

| Variable | Default | Description |
|---|---|---|
| `LLDAP_KEYCLOAK_OPTIONS__CONFIG_FILE` / `__KEYTAB` / `__CA_FILE` | `keycloak_config.toml` / `keytab/keycloak-http.keytab` / none | Seed file for the Federation tab's URL, realm, admin user and Keycloak host names (once saved on the Federation tab, those settings live in the database); the Keycloak HTTP keytab; and PEM certificates trusted for Keycloak besides the bundled roots and the system's store. The image sets `/data/keycloak_config.toml` and `/data/keytab/keycloak-http.keytab` |
| `LLDAP_KEYCLOAK_OPTIONS__ADMIN_PASS` | none | Keycloak admin password used by the Federation tab. `LLDAP_KEYCLOAK_OPTIONS__ADMIN_PASS_FILE` reads it from a file; if both are set, the plain value wins |
| `UID` / `GID` | `1000` / `1000` | User the server runs as. `LLDAP_UID` / `LLDAP_GID` still work and win when set |
| `LLDAP_CONFIG_FILE`, `LLDAP_SERVER_KEY_FILE`, `LLDAP_SERVER_KEY_SEED` | | Command-line equivalents of the config file / key settings |

### Ports and volumes

| Port | Service |
|---|---|
| `3890` | LDAP |
| `6360` | LDAPS (optional) |
| `17170` | Web UI and API |
| `88` (`88:1088`, tcp and udp) | Kerberos KDC; it listens on 1088 inside the container. Clients outside use port 88 |
| `1464` (published as 464) | kpasswd |
| `127.0.0.1:1749` | kadmin, inside the container only; not published |

| Volume | Holds |
|---|---|
| `/data` | Config, database, keytabs |
| `/var/kerberos/krb5kdc` | KDC database |

Both volumes must persist.

- The image sets `KRB5_CONFIG=/data/krb5.conf`, so `docker exec` does not pass it.
- A root start uses `gosu` to switch user. `--user` on that image fails, because `gosu` cannot switch user without root. `tini` is the init.
- The rootless image starts as user `lldap` and does not change ownership.

## Limits

| | |
|---|---|
| Architecture | 64-bit only (x86_64 and arm64; arm64 is built under emulation and not tested by us) |
| User IDs | 1 to 128 printable ASCII characters, with no space, `/` or `@` |
| Release files | Docker images `aelieth/klldap:0.8.6` and `aelieth/klldap:0.8.6-rootless` (also tagged `latest` and `latest-rootless`), and the tarballs `lldap-x86_64-glibc-v0.8.6.tar.gz` and `lldap-aarch64-glibc-v0.8.6.tar.gz`; or build from the `Dockerfile` |
| Support | A personal project, shared as-is. It is not supported by the LLDAP team |

## Documentation

| | |
|---|---|
| **Install and upgrade** | [Installation](docs/install.md) · [Migrating from LLDAP](docs/migration_guides/v0.7-from-lldap.md) · [Changing database backend](docs/database_migration.md) |
| **Kerberos** | [Kerberos](docs/kerberos.md) · [SSSD + Kerberos + Keycloak guide](docs/SSSD_LDAP_Kerberos_Setup_Guide.md) |
| **Features** | [Two-factor authentication](docs/mfa.md) · [OU policies](docs/policies.md) · [Allowed networks](docs/allowed-networks.md) · [Event logging](docs/logging.md) |
| **Scripting and internals** | [Scripting (LDAP and GraphQL)](docs/scripting.md) · [Architecture](docs/architecture.md) |
| **Help** | [FAQ](docs/faq.md) · [Building and testing](docs/testing.md) · [Changelog](CHANGELOG.md) |

## Contributions

Bugs and PRs are welcome, on a best-effort basis; see [CONTRIBUTING.md](CONTRIBUTING.md).
Run `make safety` before opening a PR. Changes that fit upstream LLDAP are better
sent there.

## License

GPL-3.0-only, see [LICENSE](LICENSE). KLLDAP contains LLDAP, © the LLDAP authors.
