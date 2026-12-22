# Frequently Asked Questions

- [I can't login](#i-cant-log-in)
- [kinit fails for a user](#kinit-fails-for-a-user)
- [Can a user be renamed?](#can-a-user-be-renamed)
- [Migrating from SQLite](#migrating-from-sqlite)
- How does KLLDAP compare [with LLDAP](#how-does-klldap-compare-with-lldap)? [With OpenLDAP](#how-does-klldap-compare-with-openldap)? [With FreeIPA](#how-does-klldap-compare-with-freeipa)? [With Kanidm](#how-does-klldap-compare-with-kanidm)?
- [Does KLLDAP support vhosts?](#does-klldap-support-vhosts)
- [Is KLLDAP supported? Can we depend on it?](#is-klldap-supported-can-we-depend-on-it)

## I can't log in!

If you just set up the server, can get to the login page but the password you
set isn't working, try the following:

- If you have changed the admin password in the config after the first run, it
  won't be used (unless you force its use with `force_ldap_user_pass_reset`).
  The config password is only for the initial admin creation. If the admin has
  Kerberos sync and Kerberos cannot take part (disabled, the realm does not
  open, a start pass fails, or the reset with the realm fails), the forced
  reset turns the admin's Kerberos sync off, with a warning and one log row
  (see [kerberos.md](kerberos.md)). Stop every other server
  that uses the database before a forced reset.
- Make sure that the `/data` folder is persistent, either to a docker volume or
  mounted from the host filesystem.
- Check if there is a `lldap_config.toml` file in `/data`. If there isn't, the
  entrypoint copies `lldap_config.docker_template.toml` there on start; fill in the
  values (passwords, secrets, ...) or set them as environment variables.
- Check if there is a `users.db` file in `/data`. If there isn't, check that the
  container user (`LLDAP_UID`, 1000 by default) can write to `/data`.
- If the log says "The private key has changed", the `key_seed`/`key_file` no longer
  matches the database: restore the right one, or restart once with
  `--force-update-private-key=true --force-ldap-user-pass-reset=true` and have every
  user reset their password.
- If two-factor authentication is on and the account is enrolled, the web login asks for
  the current code after the password. LDAP binds and `/auth/simple/login` take
  `yourpassword:123456` (password, a colon, the current code) and refuse the bare
  password. Service accounts that cannot type a code belong in `lldap_mfa_disabled`. See
  [mfa.md](mfa.md).
- An empty password is refused at sign-in: an LDAP bind with a name and no password answers 53
  (*unwillingToPerform*), and the simple login answers as any failed sign-in;
  `lldap_set_password` and the pages refuse an empty password.
- Make sure you restart the server.

## kinit fails for a user

- The user needs `kerberosSync` on, and a password set (or changed) after that: the
  principal is created on the password sync. This shows what exists:

  ```sh
  docker exec klldap \
    kadmin -k -t /data/kadm5.keytab -p admin/admin -q listprincs
  ```
- A user in `lldap_disabled` cannot get tickets by design.
- "KDC policy rejects request" with "second factor needed: sign in to the directory with
  your code ...": the user must give a second factor at the directory. Sign in with
  `yourpassword:123456` at an LDAP bind or `/auth/simple/login`, or at the web login with
  the code, then run kinit within the window (10 minutes by default). See
  [kerberos.md](kerberos.md#a-second-factor-and-kinit).
- Check the client's `krb5.conf` realm and KDC address, and that port 88 (tcp and
  udp) reaches the container. kadmin listens on loopback inside the container and
  is not published. See [kerberos.md](kerberos.md).

## Can a user be renamed?

No. A user's id is fixed when the user is created. The web UI and its API have
no rename, and an LDAP ModifyDN is answered with result 53 (*unwillingToPerform*).
An LDAP Modify changes only a user's `givenName`, `sn`, `cn`, `mail`, `avatar`,
`sshPublicKey` and `userPassword`; a Modify of any other attribute is answered
with 53 as well.

A person who needs a new sign-in name gets a new user, and the old one is
deleted. Their groups, their uid and gid numbers and their home directory have
to be carried over by hand.

## Migrating from SQLite

If you started with an SQLite database and would like to migrate to PostgreSQL or
MySQL/MariaDB, check out the [DB migration docs](database_migration.md).

## How many requests can one server answer?

By default the server answers with one worker and, on SQLite, through one database
connection. On a four-core virtual machine with SQLite, thirty web sessions reading at
once were answered about 690 times a second in all; one session alone waited 1.4 to
1.7 ms for each answer. On SQLite more workers do not raise that figure, because every
read waits for the one connection.

`workers` (`LLDAP_WORKERS`, up to the number of cores) and `database_max_connections`
(`LLDAP_DATABASE_MAX_CONNECTIONS`, 5 by default) let a server on PostgreSQL or
MySQL/MariaDB answer in parallel; that has not been measured yet. SQLite takes one
connection only, and the server does not start with more.

A bind costs more than a read: each password is stretched with Argon2, about 50 MB, on one
of the server's key-stretching slots, one for each core the server may use and at least 4.
The slots are shared fairly by client address, so one busy address does not starve the
others; a bind that waits more than 2 seconds for a slot is answered busy (LDAP result 51)
([policies.md](policies.md#lockout)). An application that binds over LDAP for each request
should keep its connection open and reuse it.

## How does KLLDAP compare with LLDAP?

KLLDAP is LLDAP plus a Kerberos KDC and kadmin inside the `lldap` process, POSIX accounts and groups, admin-managed
OUs, LDAP writes and Keycloak federation, in one container. The web UI, the GraphQL
API and the LDAP layout are LLDAP's, and `lldap-cli` works. If you do not need
Kerberos or POSIX, [LLDAP](https://github.com/lldap/lldap) is the maintained,
community-supported project.

## How does KLLDAP compare with OpenLDAP?

[OpenLDAP](https://www.openldap.org) is a full-featured, highly configurable LDAP
server. It is very powerful but complex to set up and maintain.

KLLDAP is opinionated and small: a fixed schema with a few extensions, a web UI, and
no LDAP schema administration.

## How does KLLDAP compare with FreeIPA?

[FreeIPA](http://www.freeipa.org) is a complete identity management solution (LDAP,
Kerberos, DNS, certificates, policies).

KLLDAP covers the LDAP + Kerberos part for a home lab in a single container, without
DNS, certificate management or policy engines.

## How does KLLDAP compare with Kanidm?

[Kanidm](https://kanidm.com) is a modern identity platform with OAuth, WebAuthn and a
read-only LDAPS server.

KLLDAP keeps read-write LDAP and runs a Kerberos KDC and kadmin inside the `lldap` process; it is an evolution of the
LLDAP code rather than a rewrite.

## Does KLLDAP support vhosts?

No. All users share the same base DN and realm. If you need real multi-tenancy, run
several instances.

## Is KLLDAP supported? Can we depend on it?

KLLDAP is a personal project shared as-is (GPL-3.0-only), developed for its author's home
lab; the bus factor is one, and there is no support channel. The suites in
[testing.md](testing.md) are what keeps it honest. Treat it as hobbyist software: use
it where you can maintain or fork it yourself.
