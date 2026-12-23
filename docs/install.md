# Installing KLLDAP

The Kerberos KDC runs inside the `lldap` process. You run the server from the published image
or one you build, or from the release tarball on a host.

The images are `aelieth/klldap:0.8.6` and `aelieth/klldap:0.8.6-rootless`, also tagged `latest`
and `latest-rootless`, for amd64 (x86-64-v2 or newer) and arm64. The arm64 image is built under
emulation and is not tested by us.

```sh
docker pull aelieth/klldap:0.8.6
```

To build the image yourself instead, at the root of a checkout of the `v0.8.6` tag:

```sh
docker build --build-arg VERSION=0.8.6 --tag aelieth/klldap:0.8.6 .
```

`VERSION=0.8.6` sets the image's `version` label (`dev` without it), and `aelieth/klldap:0.8.6`
is the name the examples on this page use. The build fetches its dependencies, kerber-rust
v1.3.1 among them from GitHub, so it needs the network. The
`Dockerfile`'s `rootless` target gives the rootless image; name it
`aelieth/klldap:0.8.6-rootless`. The image builds for amd64 and arm64; the arm64 image is built
under emulation and is not tested by us. To install without building, use the
[release tarball](#install-from-the-release-tarball).

KLLDAP 0.8.6 is 64-bit only (x86_64 and arm64); there is no 32-bit or ARMv7 build.

**Set a restart policy. If a Kerberos thread dies, or the server gives the
Kerberos realm up because its writes stopped reaching the database, the process
exits non-zero, and without a restart policy the container stays down. With
one, the server is back once the database answers again, after the restart and
a thirty-five-second watch.**

- [With Docker](#with-docker)
- [With Podman](#with-podman)
- [Kubernetes, TrueNAS SCALE and package repositories](#kubernetes-truenas-scale-and-package-repositories)
- [Install from the release tarball](#install-from-the-release-tarball)
- [From source](#from-source)
  - [Backend](#backend)
  - [Frontend](#frontend)
- [Shutdown and backups](#shutdown-and-backups)
- [Cross-compilation](#cross-compilation)
- [Migrating from LLDAP](#migrating-from-lldap)
- [Upgrading from KLLDAP 0.7.2](#upgrading-from-klldap-072)
- [Upgrading from KLLDAP 0.8.0](#upgrading-from-klldap-080)
- [Upgrading from KLLDAP 0.8.1](#upgrading-from-klldap-081)
- [Upgrading from KLLDAP 0.8.2](#upgrading-from-klldap-082)
- [Upgrading from KLLDAP 0.8.3](#upgrading-from-klldap-083)
- [Upgrading from KLLDAP 0.8.4](#upgrading-from-klldap-084)
- [Upgrading from KLLDAP 0.8.5](#upgrading-from-klldap-085)

### With Docker

The image persists two volumes: `/data` (configuration, the SQLite database, keytabs)
and `/var/kerberos/krb5kdc` (the KDC database).

If `UID` and `GID` are not set, the image uses `1000`. `LLDAP_UID` and `LLDAP_GID`
still work, and they win when both names are set. A root start repairs ownership of
`/data`, `/app` and the KDC directory, then `gosu` runs the server as that user. A file
under `/data` on a read-only mount of another owner is left as it is, and the start
names it; the server must still be able to read it, and a file it writes cannot be such
a mount. The simplest place for such a file is outside `/data`.
`tini` is the init. The rootless image starts as user `lldap` and does not change
ownership; `/data` must already be writable by that user. `--user` on the standard
image fails, because `gosu` cannot switch user without root. Use `aelieth/klldap:0.8.6-rootless`,
and the compose `user:` field in place of `UID` and `GID`.

The KDC listens on 1088 and kadmin on `127.0.0.1:1749`. Publish the KDC as `88:1088`
(tcp and udp). kadmin is not published. Those ports need no capability. A port below
1024, set on purpose, binds only where the engine lets any process bind a low port.
Docker does. Podman does not, unless the container is given
`--sysctl net.ipv4.ip_unprivileged_port_start=0` (untested). Elsewhere
the realm does not open, and the server comes up without it and says so
([kerberos.md](kerberos.md#when-the-realm-cannot-open)). There is no reason to change the port
inside the container; adjust the published port instead.

With every capability dropped, add back `CHOWN`, `DAC_OVERRIDE`, `SETGID` and
`SETUID`. The entrypoint changes ownership, and `gosu` switches user. Without
`DAC_OVERRIDE` it stops while creating `/data/keytab`.

On the first start, in the image, the server creates the realm, writes
`/data/kadm5.keytab` and `/data/krb5.conf`, and the healthcheck fails until the
server answers, which it does once the KDC is up. The image's healthcheck
passes a server whose realm did not open and which serves the directory alone;
`lldap healthcheck --kerberos` is the check that fails unless the realm serves
([kerberos.md](kerberos.md#health)). Tools inside the container use that `krb5.conf`, which carries the
inner port. Clients outside use port 88. See [kerberos.md](kerberos.md).

```yaml
volumes:
  lldap_data:
  kerberos_db:

services:
  klldap:
    image: aelieth/klldap:0.8.6
    container_name: klldap
    restart: unless-stopped
    ports:
      - "3890:3890"       # LDAP (do not expose publicly)
      #- "6360:6360"      # LDAPS, with LLDAP_LDAPS_OPTIONS__ENABLED=true
      - "17170:17170"     # Web UI and API
      - "88:1088/tcp"     # Kerberos KDC
      - "88:1088/udp"
    volumes:
      - lldap_data:/data
      - kerberos_db:/var/kerberos/krb5kdc
    environment:
      - UID=1000
      - GID=1000
      - TZ=Etc/UTC
      - LLDAP_JWT_SECRET=REPLACE_WITH_RANDOM_SECRET
      - LLDAP_KEY_SEED=REPLACE_WITH_RANDOM_SEED
      - LLDAP_LDAP_USER_PASS=CHANGE_ME
      - LLDAP_LDAP_BASE_DN=dc=example,dc=com
```

Secrets can come from files instead of the environment by appending `_FILE`
(`LLDAP_JWT_SECRET_FILE=/run/secrets/jwt`).

Then open `http://your-server:17170` and log in as `admin` with `LLDAP_LDAP_USER_PASS`.

### With Podman

On an x86_64 PC, name the platform when you pull from Docker Hub. The image is
published as `linux/amd64/v2`, and Podman finds no image without it:

```sh
podman pull --platform linux/amd64/v2 docker.io/aelieth/klldap:0.8.6
```

The rootless image is `:0.8.6-rootless`. Docker does not need the option.

KLLDAP runs under rootless Podman. The [quadlets](../example_configs/podman-quadlets/)
publish the KDC as `88:1088` (tcp and udp). Publishing the host's port 88 from a
rootless container is Podman's own limit. Podman says "Podman can not create
containers that bind to ports < 1024"
([rootless.md](https://github.com/containers/podman/blob/main/rootless.md)).

Rootless Podman on the standard image matches Docker on the default ports. The
server runs as uid 1000, holds no capability, and owns UDP 1088. `UID` and
`LLDAP_UID` behave as they do under Docker, and `--user` fails at `gosu`. A root
start with every capability dropped needs the same four. A port below 1024, set
on purpose, comes up without its realm.

On the rootless image the same start is uid 1000 with no capability, with or
without every capability dropped, and `UID` is ignored. A different user fails
when it does not own `/data`. When that user owns the volumes, the same start
is healthy as uid 1500 and holds no capability.

Rootful Podman matches rootless Podman on both images. The default start is
healthy as uid 1000, holds no capability, and owns UDP 1088. A port below 1024
comes up without its realm, as it does under rootless Podman and unlike Docker.

### Kubernetes, TrueNAS SCALE and package repositories

Nothing here installs KLLDAP. The image, or the release tarball, is how you run it.
Upstream's install page
covers LLDAP's chart, TrueNAS app, packages and FreeBSD port.

### Install from the release tarball

A release has two tarballs, `lldap-x86_64-glibc-v<version>.tar.gz` and
`lldap-aarch64-glibc-v<version>.tar.gz`. There is no 32-bit or ARMv7 tarball.
The aarch64 tarball is built under emulation and is not tested by us.

The x86_64 tarball needs an x86-64-v2 processor or newer, glibc 2.38 or newer,
and libgcc_s, libm and libc. It runs on AlmaLinux 10 and Debian 13.
The aarch64 tarball needs glibc 2.38 or newer too.

The tarball contains one directory, named `x86_64` or `aarch64`, with `lldap`,
`index.html`, `static/`, `pkg/`, `lldap_config.docker_template.toml`, `README.md`
and `LICENSE`.

The unit is [lldap.service](../example_configs/lldap.service). It runs
`/opt/nitnelave/lldap run` as user and group `klldap`, with working directory
`/opt/nitnelave`. That directory must be readable and writable by `klldap`.

Unpack that directory's contents into `/opt/nitnelave`, so the binary is
`/opt/nitnelave/lldap`. Copy `lldap_config.docker_template.toml` to
`/opt/nitnelave/lldap_config.toml` and edit it. The unit passes no
`--config-file`, so the server reads `lldap_config.toml` from its working
directory. Keep that file owned by `klldap` and not readable by others.

Set these keys. The template points them at the image's paths:

- `database_url`. The template uses `sqlite:////data/users.db?mode=rwc`. Point
  it under `/opt/nitnelave`, for example
  `sqlite:////opt/nitnelave/users.db?mode=rwc`.
- `assets_path` to `/opt/nitnelave`, the directory that holds `index.html`,
  `static/` and `pkg/`. Left unset it is `./app`, and the web app answers 404.
- `ldap_base_dn`. The realm is the base DN's `dc` components, joined and
  uppercased (`dc=example,dc=com` gives `EXAMPLE.COM`), unless
  `kerberos_options.realm` is set.
- `kerberos_options.data_dir`, `admin_keytab` and `client_config`. The template
  sets `/var/kerberos/krb5kdc`, `/data/kadm5.keytab` and `/data/krb5.conf`. Use
  `/opt/nitnelave/krb5kdc`, `/opt/nitnelave/kadm5.keytab` and
  `/opt/nitnelave/krb5.conf`.
- If you use the Federation tab, `keycloak_options.config_file` and
  `keycloak_options.keytab`. The template sets them under `/data`. Point them
  under `/opt/nitnelave`.

`jwt_secret`, `key_seed` and `ldap_user_pass` go in that file. Replace the
template's `key_seed`. Or set `LLDAP_JWT_SECRET`, `LLDAP_KEY_SEED` and
`LLDAP_LDAP_USER_PASS` in a systemd drop-in of your own, the same kind of file
as the PostgreSQL drop-in under [From source](#from-source).

The KDC listens on 1088, which on a host install needs no capability. For a port
below 1024, see [With Docker](#with-docker). `data_dir` is created at mode 0700
and the admin keytab is written at mode 0600: [Bootstrap](kerberos.md#bootstrap).

From `/opt/nitnelave`, run `/opt/nitnelave/lldap healthcheck`, then log in.

### From source

#### Backend

`prepare-release.sh` builds the server for the machine it runs on: on x86_64 for the x86-64-v2
instruction set, on aarch64 with no CPU flag. On x86_64:

```sh
CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS="-C target-cpu=x86-64-v2" cargo build --release -p lldap
```

The binary is `target/release/lldap`.

#### Frontend

`./app/build.sh` needs `wasm-pack` (`cargo install wasm-pack` if it is missing) and `gzip`.
It runs `wasm-pack build --target web --release`.

You can also install it as a systemd service, see
[lldap.service](../example_configs/lldap.service). The shipped unit is for
SQLite. With PostgreSQL on the same host, add a drop-in and leave that unit
as shipped:

    Wants=postgresql.service
    After=postgresql.service
    Restart=on-failure

### Shutdown and backups

**Graceful shutdown (`shutdown_grace_seconds`).** On `SIGTERM` or `SIGINT`, the server stops
accepting new connections, finishes in-flight LDAP and HTTP operations, sends an RFC 4511
Notice of Disconnection (`unavailable`) to open LDAP sessions, stops the scheduler and
embedded Kerberos realm, flushes background writers (lockout, policy, Kerberos committer and
the log writer), closes the database pool and exits 0. All of these steps share one deadline
set by `shutdown_grace_seconds` (`LLDAP_SHUTDOWN_GRACE_SECONDS`, default `5`; `0` is refused).

The shipped units leave room above the default: [lldap.service](../example_configs/lldap.service)
sets `TimeoutStopSec=15`, and
[lldap.container](../example_configs/podman-quadlets/lldap.container) sets `TimeoutStopSec=30`
with `PodmanArgs=--stop-timeout=15` (`StopTimeout=15` is equivalent on Podman 5.4+). If you
raise `shutdown_grace_seconds`, raise your container stop timeout (`stop_grace_period` in
Docker Compose, `--stop-timeout` in Podman) and systemd `TimeoutStopSec` above it so the
supervisor does not send `SIGKILL` before the server finishes closing.

**SQLite backups.** KLLDAP uses SQLite's default `DELETE` journal mode (`users.db` plus a
transient `users.db-journal` during writes). Stop the server cleanly or use SQLite's online
backup API (`sqlite3 users.db ".backup …"`) before copying the database file. If you switch
`users.db` to `WAL` mode by hand, also include `users.db-wal` and `users.db-shm` (or checkpoint
after a clean stop).

### Migrating from LLDAP

Stock LLDAP 0.6.x databases (schema 11 or older) can move to KLLDAP with their
data; users set a new password: [migration_guides/v0.7-from-lldap.md](migration_guides/v0.7-from-lldap.md).
Without both `LLDAP_FORCE_UPDATE_PRIVATE_KEY=true` and `LLDAP_FORCE_LDAP_USER_PASS_RESET=true`,
which the guide sets, the first start stops with exit code 78 and changes nothing in the database.
Moving between database backends is in [database_migration.md](database_migration.md).
Usernames must be 1 to 128 printable ASCII characters with no space, `/` or `@`,
and cannot be `krbtgt`, `kadmin`, `kiprop` or `wellknown`; KLLDAP does not support
importing or upgrading from directories with non-ASCII usernames.

### Upgrading from KLLDAP 0.7.2

Write a dump of the Kerberos realm with the 0.7.2 image before the first 0.8.6 start; 0.8.6
loads it and keeps the MIT files: [kerberos.md](kerberos.md#upgrading-from-072).
Without the dump, 0.8.6 stops at its first start with exit code 78 and changes nothing in the
database or the Kerberos files.
`aelieth/klldap:latest` is 0.8.6, so an install that names `latest` meets this.

At each start, a principal of a directory user without `kerberosSync`, a migrated one
included, is disabled, not deleted, and a `kerberos_sync` log row names it. To use it again,
turn `kerberosSync` on for the user, then change the user's password: the password change is
what brings kinit back. Or remove the principal with kadmin.

On MySQL and MariaDB schema changes are not transactional (the server commits at each DDL
statement), so take a backup before the first 0.8.6 start; if a start is interrupted
mid-migration the next start completes it.

**A 0.7.2 compose file that publishes `88:88` must publish `88:1088`, or the KDC is
unreachable after the upgrade.** If `key_seed` is unset, keep the key file the
first start writes: that write is not synced, and a lost key makes the next
start refuse.

### Upgrading from KLLDAP 0.8.0

An upgrade from the 0.8.0 pre-release was not tested.
Stop every KLLDAP server that uses the database before the first 0.8.1 start, and
do not run 0.8.0 and 0.8.1 side by side. A 0.8.1 server that finds the Kerberos realm
left open watches it for thirty-five seconds before it takes it over. A 0.8.1
holder stops serving within thirty seconds of the start of its last write that
reached the database.

### Upgrading from KLLDAP 0.8.1

**The default for a server whose Kerberos realm does not open has changed.
Until 0.8.1 such a server listened on loopback only and let in only members of
`lldap_admin`. From 0.8.2 it serves LDAP and the web interface as configured,
to every user, with Kerberos closed (`directory-only`).** Decide before the
upgrade which you want:

- To keep the old behaviour, set `kerberos_options.on_realm_failure =
  "admin-only"` (`LLDAP_KERBEROS_OPTIONS__ON_REALM_FAILURE=admin-only`) before
  the first 0.8.2 start.
- With the default, users bind and sign in while the realm is closed. The KDC
  and kadmin do not answer, a user with Kerberos sync cannot change a
  password, and creating such a user and turning sync on or off are refused
  (LDAP 52, HTTP 503) until the realm opens. Nothing is queued. Such a user is
  deleted only with a confirmation, on the web page or with `deleteUser`'s
  `confirmUserId`, which deletes its principal with it, and an LDAP Delete is
  refused.
- `/health` now answers a JSON object and 200 for such a server, and the
  image's healthcheck calls it healthy. A monitor that relied on `/health`
  answering 503, or on the container turning unhealthy, for a closed realm
  must use `lldap healthcheck --kerberos`, which fails unless the realm
  serves. A monitor that read the body of `/health` as text must read the
  object.
- A server stays `admin-only` whatever the key says when the realm's lockout
  file is missing or unreadable, when the database has never held a realm, and
  when it cannot learn that it holds the realm.

A running server that loses its realm exits, as before. See
[When the realm cannot open](kerberos.md#when-the-realm-cannot-open).

### Upgrading from KLLDAP 0.8.2

Nothing has to be set before the first start. The database gains its new tables and one new
column at that start, with no schema number change. Three things are worth knowing before you
upgrade, and a few more may touch a script or a client.

**Users who must give a second factor sign in once more.** From this release a session made
without a code no longer refreshes once its user must give one. Sessions from before the upgrade
count as made without a code, so each user with a factor is asked to sign in again when their
access token runs out, at most a day after the upgrade. Users without a factor notice nothing.

**A script that resets its own second factor must prove its password.** `resetOwnMfa` now takes a
required `passwordProof` beside the code. The proof comes from an OPAQUE sign-in: send
`"mfaResetProof": true` in the body of `/auth/opaque/login/finish`, and the answer carries
`mfaResetProof`, for a user who has a factor. It is valid for five minutes and used once.
`/auth/simple/login` gives no such proof. The web page does all this itself. See
[mfa.md](mfa.md).

**If you exported the Keycloak keytab through the API for a host name other than `keycloak`,
export it once more.** The web interface's new Kerberos page lists that principal among the
devices. The export now records it as Keycloak's, so the page will not rotate its keys behind
Keycloak's back. The Federation page's own **Export keytab** button always used `keycloak`, and
that principal is recognised without a new export.

Also changed:

- **Password-reset mails are limited per user.** A user's reset request sends mail at most once
  in `smtp_options.reset_request_interval_seconds` (300 by default), and never while a reset link
  of the user's is still open. A second request inside that time answers exactly as the first and
  sends nothing. Tell a helpdesk that asks a user to "request it again" to wait five minutes, or
  set the option; `0` turns the limit off.
- **`kerberos_options.kadmin_acl`** is read as before until an admin saves kadmin rights on the
  Kerberos page's Access tab. From that first save the rights come from the database and
  the file is no longer read; the start says so in its log. To move to the page, open the tab,
  which shows the file's lines, and save.
- **`kerberos_options.mfa_proof_window` and `mfa_proof_same_address`** are now optional. A
  configuration that sets them behaves as before, for every user. Left unset, each OU's policy
  may set its own window and address rule (`mfa-proof-window-seconds`, `mfa-proof-address`), with
  the old defaults where it does not.
- **LDAP clients.** An equality filter on a list attribute, such as
  `(sshPublicKey=ssh-ed25519 …)`, now answers error 53 where it used to match only an entry whose
  list held exactly that one value; a presence filter (`sshPublicKey=*`) is unchanged. An ADD
  keeps every value given for a list attribute and refuses an attribute named twice.
- **GraphQL and lldap-cli.** The photo attribute's type is listed as `JPEG_PHOTO`; `AVATAR` is
  still accepted as input. A script that looks for `AVATAR` in a schema listing must look for
  `JPEG_PHOTO`.
- **A session that still owes a second factor** (`always`, not yet enrolled) may set its own
  user's password and no one else's.
- **The lockout.** When the server cannot reread the lockout three times in a row, the doors the
  lockout judges refuse sign-ins until a reread succeeds; before, they went on judging from the
  last good read.

Kerberos tickets, keytabs and principals carry over untouched.

**Going back to 0.8.2.** The schema number is the same, so a 0.8.2 binary starts on the
database without complaint. It does not read the new tables, and it skips log rows of the kinds
it does not know. Refresh tokens it makes carry no mark, so after the next upgrade the users who
must give a second factor sign in once more, as at the first. Going back is not part of this
release's tests.

### Upgrading from KLLDAP 0.8.3

Nothing has to be set before the first start, and the database gains no table and no column.
Three things are worth knowing before you upgrade. A few more may touch a client or a script.

**The server now listens on IPv6 as well as IPv4.** `ldap_host` and `http_host` default to `::`
where they were `0.0.0.0`. If you never set them, the LDAP, LDAPS and web ports answer on every
IPv6 address of the host after the upgrade, as well as on IPv4. **Check your firewall before you
upgrade: a host whose rules cover only IPv4 becomes reachable over IPv6.** You choose what the
server listens on with the two keys, or `LLDAP_LDAP_HOST` and `LLDAP_HTTP_HOST`:

- **IPv4 only, as before:** set both to `0.0.0.0`.
- **IPv6 and IPv4:** leave them unset, or set `::`. An IPv4 client still appears as `a.b.c.d`
  in the logs, in address policies and in the lockout, as before.
- **One address only:** set that address, IPv4 or IPv6. The server then listens on it alone.
- **A host with IPv6 turned off** needs nothing. Where the server cannot listen on `::` at all,
  it listens on `0.0.0.0` and says so once in its log. Where IPv6 is only switched off on the
  interfaces, `::` still serves IPv4.
- **A client on the server's own host that connects to the name `localhost`,** a reverse proxy
  or a script, may now reach the server over IPv6 and appear as `::1` where it appeared as
  `127.0.0.1`. If `trusted_proxies` or an `allowed-networks` list covers `127.0.0.1` (as
  `127.0.0.1/32`, say), add `::1/128` to it: an IPv4 entry never matches an IPv6 address, both
  lists need the prefix, and `trusted_proxies` without it refuses the start. Do the same for a
  firewall rule, or point that client at `127.0.0.1`.

LDAPS follows `ldap_host`. The Kerberos ports (`kdc_host`, `kadmin_host`) are not changed.
Admin-only mode listens on both `127.0.0.1` and `::1` when the host is `::`, and on `127.0.0.1`
alone where `::1` cannot be used.

**A logout now signs the user out on every device, and a new password ends the user's sessions.**

- Logging out in one browser ends the user's sessions in every other browser and tool as well.
- When a password is set, every web session of that user made before the change stops working,
  and the user signs in again with the new password. Set in the web interface, by the user, by
  an admin or with a reset link, the sessions are ended at once. Set over LDAP, with `kadmin` or
  through the API, each older session is refused at its next request or its next refresh, and
  the log row says *session older than the password*. After changing their own password on its
  page, the user is taken to sign-in.
- Two limits to know. A session made in the very second of a change at the API, LDAP or kadmin
  doors is still honoured. And a bound LDAP connection or an issued Kerberos ticket is not ended
  by a password change, as before.
- **If `force_ldap_user_pass_reset` is `always`,** the admin's password is set again at each
  start, so every web session of the admin ends at each start of that server.
- A user who has just enrolled a second factor on its page is signed out on every device, not
  only in that browser.

**What a signed-in user may do follows their groups at once.** Removing a user from
`lldap_admin` (or any group that carries rights) takes effect on their next request. It no longer
waits, for up to a day, for their session to run out.

**StartTLS is available, and TLS can be required for binds. Both are off until you turn them
on.** Two new keys sit beside the LDAPS ones under `[ldaps_options]`:

- `starttls_enabled = true` offers StartTLS on the plain LDAP port, with the certificate and key
  LDAPS uses (`cert_file`, `key_file`). It does not need the LDAPS port to be on.
- `require_tls_for_bind = true` refuses a bind, and a password change, that arrives without TLS
  (LDAP result 13, confidentialityRequired). It takes effect only when LDAPS or StartTLS is on;
  otherwise it does nothing, and the start says so. **Turn it on only when every client uses
  LDAPS or StartTLS:** a client that still binds in clear text is refused, and its bind is
  written to the log as `tls required`, with the name it gave and its address. That password
  has crossed the network in clear text, so change it.

One thing changes with both keys off: **the LDAPS port drops a client that has not finished its
TLS handshake within 10 seconds.** The same limit applies after a StartTLS. See the
[SSSD guide](SSSD_LDAP_Kerberos_Setup_Guide.md) for the client's side.

Also changed:

- **LDAP clients: a failed bind leaves the connection anonymous.** A client that binds as one
  name, then fails a bind as another on the same connection, is no longer treated as the first
  name. It must bind again. (RFC 4513, section 4.)
- **LDAP clients: a control marked critical that KLLDAP does not act on is refused** with result
  12 (unavailableCriticalExtension), and the message names the control. Before, it was ignored
  and the operation ran. Paged results and ManageDsaIT are accepted as before. A control that is
  not marked critical is ignored, as before.
- **LDAP clients: three smaller answers.** The paged-results control comes back only on a search
  that asked for it. An unknown extended operation answers result 2 (protocolError) where it
  answered 53. An Abandon request gets no answer.
- **The root DSE** no longer lists `1.3.6.1.4.1.4203.1.9.1` under `supportedControl`. It was
  never a control KLLDAP acted on.
- **Attributes you marked as not visible** are no longer returned over LDAP to a user reading
  their own entry. Admins, password managers and the read-only groups see them as before.
- **Date filters work.** `>=`, `<=` and `=` on `createTimestamp`, `modifyTimestamp` and
  `pwdChangedTime` take a time in LDAP's form (`20261202193854Z`) or RFC 3339
  (`2026-12-02T19:38:54Z`), for users and groups, on all four databases. Equality covers the
  span the value is written to: a value to the second matches that whole second, and a value
  the server itself returned matches that entry. A value that is neither form is refused with
  result 53 and a message. `pwdChangedTime` is kept in whole seconds from now on. See
  [scripting.md](scripting.md).
- **Substring filters are right on every database.** A substring filter on the first name or
  the last name (`(givenName=*ob*)`) failed on PostgreSQL and was case-sensitive on MySQL and
  MariaDB. It now ignores case everywhere (on SQLite for ASCII letters only; on PostgreSQL for
  the letters of the database's locale). `%` and `_` in a filter's text no longer act as wildcards, in any substring
  filter. A substring filter on a list-valued attribute, `sshPublicKey` among them, now answers
  result 53, as an equality filter on a list does.
- **Filters on attributes you created work** for equality, presence and substrings; before, such
  a filter matched nothing. See [scripting.md](scripting.md).
- **Sudo for SSSD clients.** Members of the built-in group `lldap_sudohost` may now be given sudo
  on a client: KLLDAP serves one sudo rule for them under `ou=sudoers`. **Nothing changes on a
  client until you point its sudo search there** (`ldap_sudo_search_base`); see the
  [SSSD guide](SSSD_LDAP_Kerberos_Setup_Guide.md). The name `sudoers` can no longer be given to a
  new OU. If you already have an OU of that name, it keeps working and the sudo rule is not
  served; the start says so in its log.
- **A token of a user who has been deleted** is refused with *user not found*, where the log
  said *groups: unreadable*.
- **The log is quieter.** The LDAP library's own warning for an unknown control is no longer
  printed.
- **Containers: a read-only file under `/data`** that the server's user does not own no longer
  stops the start; the start names it and goes on. See the note on the entrypoint above.

### Upgrading from KLLDAP 0.8.4

Nothing has to be set before the first start: the server adds its new tables and columns itself
when it starts, and there is nothing to run by hand. Servers that share one database (only with
Kerberos disabled; see [policies.md](policies.md)) should all run the same version. A few changes
may touch a client, a script, a supervisor or a container's memory limit.

- **A bound LDAP connection whose user's password has since changed, or whose user has been
  disabled or removed,** is answered with result 8 (strongerAuthRequired) at its next operation.
  It must bind again within 5 seconds; any other operation, a failed Bind, or no Bind in that time
  ends it, with a Notice of Disconnection first (see [logging.md](logging.md)).
- **A Kerberos ticket issued before a password change** can no longer be renewed or used for a
  service ticket; a service ticket already issued runs to its end.
- **kpasswd is on by default** and listens on 1464 inside the container. Clients reach it on 464
  once that port is published, TCP and UDP, as the example quadlet now does. A unit copied from an
  earlier example needs its two `PublishPort` lines. `enable_kpasswd = false` binds nothing. See
  [kerberos.md](kerberos.md).
- **A supervisor must wait longer than `shutdown_grace_seconds`** (default 5) before it kills the
  server; see the stop paragraph above. The shipped `lldap.service` sets `TimeoutStopSec=15`, and
  `lldap.container` sets `TimeoutStopSec=30` with `PodmanArgs=--stop-timeout=15`. A unit copied
  from an earlier example has none of these lines.
- **Key stretching holds about 50 MB per slot,** with one slot for each core the server may use
  (at least 4) and one more: 850 MB on 16 cores, where 0.8.4's fixed 4 slots held 200 MB. Size a
  container's memory limit for its CPU count.
- **A group can no longer sit in `people`,** an OU under it, or no OU, because LDAP reads such DNs
  as users. Move any group already there to another OU; nothing moves them automatically.
- **A script that deletes an OU holding users or groups** must add `members: MOVE` to `deleteOu`;
  without it, the delete is refused and nothing changes.
- **GraphQL: `exportKeytabForKeycloak` takes no argument.** It exports the host names saved on the
  Federation page. A script that passed `hostname` must drop it.
- **GraphQL: `keycloakSuggestedConfig` answers `hosts`, a list,** in place of `keycloakHostname`.
  A script that read `keycloakHostname` must read `hosts`.
- **A Keycloak target saved before 0.8.5 has no host names.** It reads as the one name
  `keycloak.<domain>`, the name earlier versions exported, so the next export makes the same
  principal. If Keycloak answers at another name, save that name on the Federation page and export
  again.
- **After an export, the keytab holds the previous keys too,** until the hourly cleanup drops
  them.
- **New optional setting: `keycloak_options.ca_file`** (`LLDAP_KEYCLOAK_OPTIONS__CA_FILE`), a PEM
  file of certificates trusted for Keycloak besides the bundled roots and the system's store.
- **A device can have several host names:** `createKerberosDevice` takes `otherHosts`, and each
  principal answers `names`. Both are additions. At start, the server adds a `device` column to
  `kerberos_devices`; a database from 0.8.4 needs nothing else.
- **Two attributes report a disabled user,** worked out from `lldap_disabled`: `loginDisabled`
  (present, `TRUE`, on a disabled user) and the new `accountEnabled` (`TRUE` or `FALSE` on every
  user). A push to Keycloak maps `accountEnabled` to Keycloak's `enabled`; a push over a realm
  made before 0.8.5 adds that mapper.

### Upgrading from KLLDAP 0.8.5

Databases from 0.8.0 or later upgrade in place; nothing has to be run by hand. A 0.7.2 database
first needs its realm dump ([Upgrading from KLLDAP 0.7.2](#upgrading-from-klldap-072)). Stop every
KLLDAP server sharing a database before the first start of 0.8.6. A few changes may touch scripts,
container tooling, or LDAP clients:

- **The first start adds eleven database indexes,** so it takes longer on a large directory. Nothing
  else is needed.
- **Usernames must be printable ASCII for all users.** New user creation requires 1 to 128
  printable ASCII characters with no space, `/` or `@`, and refuses `krbtgt`, `kadmin`, `kiprop`
  and `wellknown`; KLLDAP does not support importing or upgrading from directories with non-ASCII
  usernames.
- **LDAP searches for `*` (or with no attribute list) now return ordinary attributes only.**
  Operational attributes are returned when asked for by name or with `+` (RFC 4511). The root DSE
  now returns only `objectClass` for `*` (ask for `+`, or for `namingContexts`, `supportedControl`
  and the others by name); `cn=Subschema` returns only `objectClass` and `cn` (ask for
  `attributeTypes`, `objectClasses`, `matchingRules` and `ldapSyntaxes` by name); and the domain
  entry no longer returns `hasSubordinates`, `structuralObjectClass` and `subschemaSubentry` for
  `*`. User and group entries answer `*` as before.
- **The container image no longer includes `wget`, `gnupg` or `shadow-utils`.** Any custom script
  running inside the container that depends on them must bring its own. Release binaries are
  stripped.
- **Kerberos settings and Keycloak federation settings are saved in the database** once edited from
  their pages. Until the first save, the config file and environment apply as before; saved
  Kerberos settings take effect at the realm's next start.
- **Dependencies:** `sea-orm` 2.0.4, `sqlx` 0.9.1 (with bundled SQLite 3.54.1), `actix-web` 4.23.1,
  and `argon2` 0.5.3. Stored passwords are unchanged and existing sign-ins continue to work.
