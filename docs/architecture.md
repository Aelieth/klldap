# Architecture

The server is entirely written in Rust, using [actix](https://actix.rs) for the
backend and [yew](https://yew.rs) for the frontend. The KDC and kadmin run inside
the `lldap` process.

Backend:
* Listens on a port for LDAP protocol.
  * Reads: bind, search (base/one/subtree, filters, `memberOf`, operational
    attributes, subschema, root DSE), compare, whoami.
  * Writes: add users and groups, modify a user's attributes and password (Replace,
    Add, Delete), delete users and groups, and the password-modify extended operation.
* Listens on another port for HTTP traffic.
  * The authentication API, based on JWTs, is under "/auth".
  * The user management API is a GraphQL API under "/api/graphql". The schema
    is defined in `schema.graphql`.
  * The static frontend files are served by this port too.
* Keeps the KDC in step: principals are created, updated, disabled and deleted as
  users are created, get a password, join or leave `lldap_disabled`, or are deleted.
  In the image, the KDC's own database lives in `/var/kerberos/krb5kdc` and the
  admin keytab in `/data/kadm5.keytab`.

Note that HTTPS is currently not supported. This can be worked around by using
a reverse proxy in front of the server (for the HTTP API) that wraps/unwraps
the HTTPS messages. LDAPS is supported.

Frontend:
* User management UI, plus OU management, POSIX settings and the Keycloak
  Federation tab.
* Written in Rust compiled to WASM as an SPA with the Yew library.
* Based on components, with a React-like framework.

Data storage:
* The data (users, groups, memberships, OUs, POSIX settings, active JWTs, ...) is
  stored in SQL.
* SQLite by default. PostgreSQL, MySQL and MariaDB are tested: the migrations,
  the Kerberos tables, the conformance suite, a kill of the server after an
  acknowledged write, and two servers on one database. A power cut is not
  tested on MySQL or MariaDB, and schema changes there are not transactional,
  so back up first. See [DB Migration](database_migration.md).
* The attribute schema (names, aliases, types, flags) is compiled in:
  `crates/schema/src/public_schema.rs`. Custom attributes live in the database.

### Code organization

* `server/`: the binary — configuration, the LDAP and HTTP servers, the healthcheck.
* `app/`: the frontend.
  * `src/components`: the pages and their components.
  * `src/infra`: tools and utilities.
* `crates/auth`: the shared structures needed for authentication, the interface
  between front and back-end (OPAQUE structures, JWT format).
* `crates/domain`, `crates/domain-model`, `crates/domain-handlers`: domain types,
  SeaORM models, and the backend-handler traits, including the `KerberosSync` seam
  that ldap/sql/graphql call and the server binds to the real KDC (async: the live binding
  runs each KDC write, one at a time, on tokio's blocking pool, never on the actix worker),
  and the logging seam (`logging.rs`: event model, per-request context, sink registry)
  that the handlers record into and the server binds to the SQL writer.
* `crates/sql-backend-handler`: the SQL implementation of the handlers, the
  migrations (v12/v13 are KLLDAP's; v13 carries the `logs` table through
  `ensure_logs`), the log writer (batched, coalescing repeated binds), retention and the
  log lookups (list, summary, activity), and the POSIX validators.
* `crates/access-control`: the permission-checked handles the APIs go through.
* `crates/ldap`: the LDAP protocol layer (search, create, modify, delete, compare,
  password), its DN model and the operational-attribute table.
* `crates/graphql-server`: the GraphQL API, mutations split by concern (users and
  groups, OUs, POSIX, Kerberos, Keycloak) and the admin-only log queries (`logs`,
  `logSummary`, `logActivity`).
* `crates/schema`: the attribute schema hub.
* `crates/kerberos`: the embedded KDC and kadmin (`kerber-rust` on the server's
  threads) and the `KerberosSync` that keeps principals in step with the directory.
* `crates/keycloak`: the Keycloak admin client used by the Federation tab.
* `crates/opaque-handler`: the OPAQUE registration ceremony.
  Cleartext binds and password sets do their OPAQUE key stretching
  on the blocking pool, gated per client address (one slot per usable core,
  at least four, plus one reserved login slot).
* `crates/mfa`, `crates/validation`, `crates/frontend-options`, `crates/test-utils`.
* `migration-tool/`, `set-password/`: the upstream command-line tools.
* `fuzz/`: `cargo-fuzz` targets for the LDAP wire frame reader and message decoders.
* `gate/`: the container gate suite (see [testing.md](testing.md)).

## Authentication

### Passwords

Authentication is done via the OPAQUE protocol, meaning that the passwords are
never sent to the server, but instead the client proves that they know the
correct password (zero-knowledge proof). This is likely overkill, especially
considered that the LDAP interface requires sending the password in cleartext
to the server, but it's one less potential flaw (especially since the LDAP
interface can be restricted to an internal docker-only network while the web
app is exposed to the Internet).

OPAQUE's "passwords" (user-specific blobs of data that can only be used in a
zero-knowledge proof that the password is correct) are hashed using Argon2, the
state of the art in terms of password storage. They are hashed using a secret
provided in the configuration (which can be given as environment variable,
command line argument or a file as well): this should be kept secret and
shouldn't change (it would invalidate all passwords). Note that even if it was
compromised, the attacker wouldn't be able to decrypt the passwords without
running an expensive brute-force search independently for each password.

The KDC needs the plaintext once, to set the principal's key, and only for a user
with Kerberos sync. For such a user the web UI and `lldap_set_password` seal the
password with RSA-OAEP inside the OPAQUE registration finish, labelled for that
user and that start; the LDAP and GraphQL password paths already hold it. The server derives the
OPAQUE record and the keys from it in one transaction and drops it when the request
ends. For any other user the web UI sends no seal, so the server never sees the
password. KLLDAP keeps no copy; the KDC stores its own keys in its own database.
The pages and `lldap_set_password` given an admin password seal only to the key their own
OPAQUE sign-in bound as the login's context; the e-mail reset page and the tool given a token
seal to the key as the start answers it, so the web port needs TLS
([kerberos.md](kerberos.md)). GraphQL serves no envelope key.
KLLDAP's own copies of a password on these paths are wiped when they are dropped; the copies
a library or the browser owns (HTTP bodies, GraphQL's parsed variables, the LDAP library's
buffers, form fields) are not ([kerberos.md](kerberos.md) lists both).

The optional TOTP second factor ([mfa.md](mfa.md)) is checked in the login handler:
`SqlBackendHandler::bind` splits `password:code`, and `login_finish` takes the code the web
page sends in its second step (`totp_code`); both verify it the same way, so the three doors
share one decision and the event log sees one row per login. The OU policy items
([policies.md](policies.md#resolution)) are judged in the same handler, through
`enforcement::admit`: at the LDAP bind and `/auth/simple/login` after a right password, before
a code or an enrolment is asked for, and again with the code; at the web login when the
sign-in starts (`login_start`), and a refused user's sign-in fails as a wrong password's does.

### LDAP connections

An LDAP connection holds who is bound, not what they may do. Rights are read from the
database at each operation, so removing a user from a group, or from `lldap_admin`, takes
effect at that connection's next operation, not at its next bind. A bound user who has
since been deleted or disabled is refused at the next operation, with result 50
(insufficientAccessRights): "user not found" if the user is gone, "Account disabled" if
they are disabled. A failed read of their rights gives result 52 (unavailable): "groups:
unreadable", or "the database did not answer in time" when the read was given up. The
connection stays open.

### JWTs and refresh tokens

When logging in for the first time, users are provided with a refresh token
that gets stored in an HTTP-only cookie, valid for 30 days. They can use this
token to get a JWT to get access to various servers: the JWT lists the groups
the user belongs to. To simplify the setup, there is a single JWT secret that
should be shared between the authentication server and the application servers;
and users don't get a different token per application server
(this could be implemented, we just didn't have any use case yet).

JWTs are only valid for one day: when they expire, a new JWT can be obtained
from the authentication server using the refresh token. If the user stays
logged in, they would only have to type their password once a month.

#### Logout

A sign-out removes that user's refresh token and marks the session ended in the
database. A logout acts only on a refresh token the server holds for that user; any
other token changes nothing, and the answer still clears the cookies. Each web
request reads that mark. There is no list of ended sessions kept
in memory, and nothing to subscribe to. A sign-out on one server is refused on every
server that shares the database, at that token's next use. A deleted user's old token
answers "user not found".

When a new password ends a user's sessions and the database write of that end fails,
the token is not ended on this server either; the password rule still refuses every
session made before the new password.
