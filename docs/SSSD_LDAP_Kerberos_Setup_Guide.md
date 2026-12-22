# SSSD + LDAP + Kerberos Setup Guide

A complete configuration for **SSSD** against KLLDAP using a hybrid **LDAP + Kerberos**
model:

- **Identity (users, groups, POSIX attributes)**: provided by LDAP (KLLDAP)
- **Authentication**: provided by Kerberos (KLLDAP's KDC)
- Covers both **insecure/testing** and **secure/production** setups
- Includes SELinux configuration for standard and non-standard ports

Placeholders used below: realm `EXAMPLE.COM`, base DN `dc=example,dc=com`, KLLDAP host
`192.0.2.10`. Replace them with yours; the realm is derived from your base DN
(`dc=example,dc=com` → `EXAMPLE.COM`) unless `kerberos_options.realm`
(`LLDAP_KERBEROS_OPTIONS__REALM`) overrides it.

---

## 1. Prerequisites (Fedora; adjust to your distro)

```bash
sudo dnf install sssd sssd-ldap sssd-krb5 krb5-workstation oddjob -y
sudo authselect select sssd with-mkhomedir
```

---

## 2. Kerberos Client Configuration (`/etc/krb5.conf`)

Proper `krb5.conf` configuration is essential for both SSSD and browser SPNEGO to work
correctly.

### 2.1 Recommended `/etc/krb5.conf`

```ini
# To opt out of the system crypto-policies configuration of krb5, remove the
# symlink at /etc/krb5.conf.d/crypto-policies which will not be recreated.
includedir /etc/krb5.conf.d/

[logging]
    default = FILE:/var/log/krb5libs.log

[libdefaults]
    dns_lookup_realm = false
    dns_lookup_kdc = false
    ticket_lifetime = 24h
    renew_lifetime = 7d
    forwardable = true
    rdns = false
    pkinit_anchors = FILE:/etc/pki/tls/certs/ca-bundle.crt
    spake_preauth_groups = edwards25519
    dns_canonicalize_hostname = fallback
    qualify_shortname = ""
    default_realm = EXAMPLE.COM
    default_ccache_name = KEYRING:persistent:%{uid}

[realms]
    EXAMPLE.COM = {
        kdc = 192.0.2.10
        kpasswd_server = 192.0.2.10
    }

[domain_realm]
    .example.com = EXAMPLE.COM
    example.com = EXAMPLE.COM
```

### 2.2 Alternative: explicit encryption types

```ini
[libdefaults]
    default_realm = EXAMPLE.COM
    dns_lookup_realm = false
    dns_lookup_kdc = false
    ticket_lifetime = 24h
    renew_lifetime = 7d
    forwardable = true
    proxiable = false
    rdns = false
    dns_canonicalize_hostname = fallback
    default_ccache_name = KEYRING:persistent:%{uid}
    permitted_enctypes = aes256-cts-hmac-sha1-96 aes128-cts-hmac-sha1-96
    default_tkt_enctypes = aes256-cts-hmac-sha1-96 aes128-cts-hmac-sha1-96
    default_tgs_enctypes = aes256-cts-hmac-sha1-96 aes128-cts-hmac-sha1-96

[realms]
    EXAMPLE.COM = {
        kdc = 192.0.2.10:88
        kpasswd_server = 192.0.2.10:464
    }

[domain_realm]
    .example.com = EXAMPLE.COM
    example.com = EXAMPLE.COM
```

This version explicitly prefers **AES256** encryption, which helps avoid the "Cannot
find key of appropriate type" errors with Java applications like Keycloak.

KLLDAP's image publishes the KDC (88) and kpasswd (464, UDP and TCP). A user
changes their own password with `kpasswd`, or with `passwd` through SSSD, and
KLLDAP keeps the directory and the KDC in step. Another user's password is set in
KLLDAP. These client files set no `admin_server` and do not look the KDC up in
DNS, so name kpasswd in the realm's section: `kpasswd_server = <KLLDAP host>`.
kadmin listens on loopback inside the container; an `admin_server` line applies
only if the operator has changed `kadmin_host` or `kadmin_port`.

The user needs `kerberosSync` on, and a password set after it was turned on.

Test it:

```bash
kinit youruser@EXAMPLE.COM
klist
```

---

## 3. Insecure / Testing Configuration (Plain LDAP)

Use this configuration during initial testing or in trusted internal networks.

### `sssd.conf` – Insecure Template

The file is `example_configs/sssd/sssd-insecure.conf`:

```ini
[sssd]
services = nss, pam
domains = klldap

[nss]
filter_users = root,daemon,bin,sys,adm,disk,mem,kmem,wheel
filter_groups = root,bin,daemon,sys,adm,disk,mem,kmem,wheel

[domain/klldap]
# === Identity Provider (LDAP) ===
id_provider = ldap
ldap_uri = ldap://192.0.2.10:3890
ldap_search_base = dc=example,dc=com
# Users and groups of a custom OU sit beside people and groups, not below them.
ldap_user_search_base = dc=example,dc=com
ldap_group_search_base = dc=example,dc=com

ldap_schema = rfc2307bis
ldap_user_object_class = posixAccount
ldap_user_name = uid
ldap_user_uid_number = uidNumber
ldap_user_gid_number = gidNumber
ldap_user_home_directory = homeDirectory
ldap_user_shell = loginShell

ldap_group_object_class = posixGroup
ldap_group_name = cn
ldap_group_gid_number = gidNumber
# Set ldap_user_uuid = entryUUID only if you want UUIDs; not required for getent/login.

ldap_default_bind_dn = uid=admin,ou=people,dc=example,dc=com
ldap_default_authtok = YourSecureAdminPassword

# Disable TLS checks for plain LDAP
ldap_id_use_start_tls = false
ldap_tls_reqcert = never
ldap_auth_disable_tls_never_use_in_production = true
ldap_id_mapping = false

# === Authentication Provider (Kerberos) ===
auth_provider = krb5
krb5_server = 192.0.2.10
krb5_realm = EXAMPLE.COM
krb5_validate = false
krb5_store_password_if_offline = true

# Password changes go through KLLDAP's LDAP password-modify operation
# (RFC 3062, self-service), which also updates the KDC principal.
# kpasswd on port 464 works as well.
chpass_provider = ldap

access_provider = permit
enumerate = false
cache_credentials = true
use_fully_qualified_names = false
```

This template sets `ldap_id_use_start_tls = false` because it is for testing on plain LDAP. On
a server with `require_tls_for_bind = true` it cannot bind.

**Apply the configuration:**

```bash
sudo chmod 600 /etc/sssd/sssd.conf
sudo chown root:root /etc/sssd/sssd.conf
sudo sssctl config-check
sudo systemctl restart sssd
```

---

## 4. Secure Production Configuration (Recommended)

Use **LDAPS** or **StartTLS** in production. Both need a certificate on the server, set under
`[ldaps_options]` (`cert_file`, `key_file`):

- **LDAPS** is its own port (6360 by default): `ldaps_options.enabled = true`.
- **StartTLS** upgrades a connection on the plain LDAP port (3890 by default):
  `ldaps_options.starttls_enabled = true`. It is off unless you set it.

With either one on, `ldaps_options.require_tls_for_bind = true` makes the server refuse a bind,
or a password change, that arrives without TLS. Turn it on once every client uses TLS: a client
that still binds in clear text is refused, and the log names it (`tls required`).

For either one the client checks the server's certificate, so three things must be right:

- **The certificate names what the client connects to.** It needs a subject alternative name
  for the host name, or the IP address, written in `ldap_uri`.
- **The client trusts the authority that signed it.** Point `ldap_tls_cacert` at that CA's
  certificate unless it is already in the system's trust store, and keep
  `ldap_tls_reqcert = demand`.
- **The server sends its whole chain.** Put the server's certificate first in `cert_file`, then
  any intermediate CA. Without the intermediate, a client that trusts only the root refuses
  the server.

A self-signed certificate works too, if it is not marked as a CA. A plain `openssl req -x509`
marks it, and some clients then refuse it. This command does not. Put your server's name in both
places:

```bash
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 3650 \
  -keyout key.pem -out cert.pem -subj "/CN=ldap.example.com" \
  -addext "subjectAltName=DNS:ldap.example.com" \
  -addext "basicConstraints=critical,CA:FALSE"
```

`openssl x509 -in cert.pem -noout -text` must then show `Basic Constraints` once, with
`CA:FALSE`. Give each client a copy of `cert.pem` as its `ldap_tls_cacert`, never `key.pem`.

### Minimal Secure Production Template

The file is `example_configs/sssd/sssd-secure.conf`:

```ini
[sssd]
services = nss, pam
domains = klldap

[nss]
filter_users = root,daemon,bin,sys,adm,disk,mem,kmem,wheel
filter_groups = root,bin,daemon,sys,adm,disk,mem,kmem,wheel

[domain/klldap]
# === Identity from LDAP ===
id_provider = ldap
# Use ldaps:// for LDAPS
ldap_uri = ldaps://ldap.example.com:6360
ldap_search_base = dc=example,dc=com
# Users and groups of a custom OU sit beside people and groups, not below them.
ldap_user_search_base = dc=example,dc=com
ldap_group_search_base = dc=example,dc=com

ldap_schema = rfc2307bis
ldap_user_object_class = posixAccount
ldap_user_name = uid
ldap_user_uid_number = uidNumber
ldap_user_gid_number = gidNumber
ldap_user_home_directory = homeDirectory
ldap_user_shell = loginShell

ldap_group_object_class = posixGroup
ldap_group_name = cn
ldap_group_gid_number = gidNumber

ldap_default_bind_dn = uid=binduser,ou=people,dc=example,dc=com
ldap_default_authtok = YourSecureBindPassword

# === TLS / Security Settings ===
# ldap_id_use_start_tls is for ldap:// only; see "StartTLS instead of LDAPS" below.
ldap_tls_reqcert = demand
# ldap_tls_cacert = /etc/pki/tls/certs/ca-bundle.crt   # Uncomment if using custom CA

# === Kerberos Authentication ===
auth_provider = krb5
krb5_server = ldap.example.com
krb5_realm = EXAMPLE.COM
# Recommended in production (requires host keytab)
krb5_validate = true
krb5_store_password_if_offline = true

chpass_provider = ldap

# Consider "ldap" or "simple" for stricter control
access_provider = permit
enumerate = false
cache_credentials = true
use_fully_qualified_names = false
```

**StartTLS instead of LDAPS.** Change two lines of the template:

    ldap_uri = ldap://ldap.example.com:3890
    ldap_id_use_start_tls = true

SSSD then asks for TLS before it binds and does not go on without it. The server must have
`starttls_enabled = true`; without it SSSD cannot connect. Recent SSSD versions turn
`ldap_id_use_start_tls` on by default (sssd-ldap(5): "Default: true"), so set it explicitly
either way. Keep `ldap_tls_reqcert = demand`, and set `ldap_tls_cacert` as described above.

**Group member dereferencing (ASQ).** KLLDAP advertises the Attribute Scoped Query control
(`1.2.840.113556.1.4.1504`). Under `ldap_schema = rfc2307bis` with group nesting enabled (SSSD's
default), SSSD automatically resolves large group memberships in one paged ASQ search once a group
has more uncached members than `ldap_deref_threshold` (default `10`). Set
`ldap_deref_threshold = 0` in `[domain/klldap]` to disable dereferencing and fall back to
per-member lookups, or adjust the number to change when SSSD switches to ASQ. SSSD does not
dereference at all when any user or group search base carries a filter
(`dc=example,dc=com?subtree?(…)`); it then looks members up one by one, as with
`ldap_deref_threshold = 0`.

**Notes for Production:**

- Never use plain LDAP in production. Choose LDAPS or StartTLS as above, and turn on
  `require_tls_for_bind` on the server once every client uses one of them.
- Set `krb5_validate = true` after deploying a host keytab.
- Do not turn on `krb5_use_fast` where a user who turned on the code at kinit signs in: SSSD
  armors with the host's keytab, which the code at kinit refuses; for SSSD the window stays the
  way, so within the window after a sign-in with the code at a directory door SSSD's login gets
  that user's ticket ([kerberos.md](kerberos.md#a-second-factor-and-kinit)).
- Use a dedicated bind user with minimal privileges (a member of `lldap_strict_readonly`).
- Consider changing `access_provider` to `ldap` for group-based access control.

### 4.1 The host keytab

`krb5_validate = true` needs a keytab for this host. sssd-krb5(5) describes the option: "Verify
with the help of krb5_keytab that the TGT obtained has not been spoofed."

Make the host's principal and keytab on KLLDAP's Kerberos page ([kerberos.md](kerberos.md#principals)):

1. Sign in to the web interface as an admin, over HTTPS, and open **Kerberos**, then **Devices**.
2. **Add device**: kind **Host**, and the host's full name as its clients and the KDC know it
   (`client1.example.com`). The page shows the name it will make, `host/client1.example.com@EXAMPLE.COM`.
3. Download the keytab. This is the only time it is offered.
4. Copy it to the host as `/etc/krb5.keytab`, owned by root with mode 0600, and delete the
   downloaded copy. This replaces the file: on a host whose keytab already holds other
   principals (an `nfs/` service beside `host/`, for one), merge the new entries into it with
   `ktutil` (`rkt` each file, then `wkt`) instead.

   ```bash
   sudo install -o root -g root -m 0600 client1.example.com.host.keytab /etc/krb5.keytab
   sudo klist -kt /etc/krb5.keytab
   ```

5. Set `krb5_validate = true` and restart SSSD.

To change the host's keys later, use **Rotate keys** on the device's page and install the new
keytab at once. Between the rotate and the install the host cannot read tickets made with its new
key, so logins that validate fail on that host until the new keytab is in place. Choose **Routine
change** unless the old keytab may have leaked.

An admin can do the same with kadmin inside the container; the page then shows the device as
made outside it:

```bash
docker exec klldap kadmin -k -t /data/kadm5.keytab -p admin/admin \
  -q 'addprinc -randkey host/client1.example.com'
docker exec klldap kadmin -k -t /data/kadm5.keytab -p admin/admin \
  -q 'ktadd -k /data/client1.keytab host/client1.example.com'
docker cp klldap:/data/client1.keytab . && docker exec klldap rm /data/client1.keytab
```

### 4.2 Sudo rules

KLLDAP serves one sudo rule: **members of the built-in group `lldap_sudohost` may run any command
on any host.** Add a user to that group in the web interface; remove them, or disable them, and
they leave the rule. Nothing changes on a client until you set it up as below.

Before you start, the client must already see its users through SSSD (`getent passwd <user>`
answers). Two things stop that more often than anything else:

- **SELinux.** On an enforcing client (Fedora, RHEL) SSSD may not connect to port 3890 until the
  port is labelled: `sudo semanage port -a -t ldap_port_t -p tcp 3890` (section 5), or serve
  LDAP on 389 or 636.
- **POSIX attributes.** SSSD shows only users that have `uidNumber`, `gidNumber`,
  `homeDirectory` and `loginShell`. Turn on automatic assignment in the web interface's POSIX
  settings, or set the four on each user.
- **POSIX groups.** SSSD shows only groups that have a `gidNumber`. KLLDAP's own
  groups (`lldap_admin`, `lldap_password_manager`, `lldap_strict_readonly`,
  `lldap_disabled` and `lldap_sudohost`) have none by themselves, so they are not
  POSIX groups and SSSD does not return them until an admin gives one a number:
  set a free `gidNumber` from 3000 to 60000 on that group's page.
- `%lldap_sudohost` in sudoers matches only once `lldap_sudohost` has a `gidNumber`;
  see POSIX groups above.

On the client:

1. Let sudo read from SSSD. `/etc/nsswitch.conf` needs this line:

       sudoers: files sss

   On Fedora and RHEL that file is written by authselect. If the `sssd` profile is already
   selected, as section 1 does, add the feature to it:

       sudo authselect enable-feature with-sudo

   To select the profile and its features in one step, name every feature you use with it:

       sudo authselect select sssd with-mkhomedir with-sudo

   If authselect answers that the existing configuration was not made by it, add `--force`.
   authselect(8): "Write changes even if the previous configuration was not created by
   authselect but by other tool or by manual changes. This option will automatically backup
   system files before writing any change".

2. In `sssd.conf`, add `sudo` to the services and point the sudo search at the rule's place:

       [sssd]
       services = nss, pam, sudo

       [domain/klldap]
           sudo_provider = ldap
           ldap_sudo_search_base = ou=sudoers,dc=example,dc=com

   **`ldap_sudo_search_base` is required.** KLLDAP returns the rule only to a search based at
   `ou=sudoers`; a search from the directory's base does not find it.

3. Restart SSSD, then check as a member of the group:

       sudo -l

The bind account must be able to read the whole directory (a member of `lldap_strict_readonly`,
as above); the rule is not shown to an ordinary user's own search.

**How quickly a change reaches a client.** SSSD asks for changed rules at its "smart refresh"
(`ldap_sudo_smart_refresh_interval`; sssd-ldap(5) gives 900 seconds as the default) and reloads
all rules at its full refresh (`ldap_sudo_full_refresh_interval`, 6 hours by default). The smart
refresh asks for rules changed since its last look (`modifyTimestamp>=`), and KLLDAP answers
that question. What follows depends on whether the group still has a member:

- **A member added, or one of several removed or disabled:** the rule is still served, with its
  members as they now are, and the client has the change at its next smart refresh.
- **The last member removed or disabled:** KLLDAP no longer serves the rule, and a smart refresh
  does not notice a rule that is gone. The client goes on using its cached copy until that copy
  expires (`entry_cache_sudo_timeout`, which defaults to `entry_cache_timeout`, 5400 seconds) or
  the full refresh runs, whichever comes first. SSSD treats any sudo rule deleted on its server
  this way (sssd-sudo(5)).
- **To take sudo away at once,** run `sudo sss_cache -R` on the client: it drops the cached sudo
  rules. To shorten the wait for every such change, set `entry_cache_sudo_timeout` lower in the
  domain's section of `sssd.conf`.

Measured on a Fedora client with the smart refresh set to 5 seconds: one of two members removed
lost sudo within 10 seconds; after the last member was removed the client still granted sudo half
a minute later, and refused it one second after `sss_cache -R`.

What KLLDAP does not serve yet: rules for particular hosts or commands, run-as users, options and
`cn=defaults`.

---

## 5. SELinux Configuration

### Standard Ports (Usually Pre-Allowed)

| Port | Service     | SELinux Type      |
|------|-------------|-------------------|
| 389  | LDAP        | `ldap_port_t`     |
| 636  | LDAPS       | `ldap_port_t`     |
| 88   | Kerberos    | `kerberos_port_t` |
| 464  | kpasswd     | `kerberos_port_t` |

### Non-Standard LDAP Port (e.g. 3890)

```bash
# Allow the custom LDAP ports (3890 plain, 6360 LDAPS)
sudo semanage port -a -t ldap_port_t -p tcp 3890
sudo semanage port -a -t ldap_port_t -p tcp 6360

# Verify
sudo semanage port -l | grep ldap_port_t
```

### Useful SELinux Commands

```bash
# Add custom port
sudo semanage port -a -t ldap_port_t -p tcp 3890 # Insecure
sudo semanage port -a -t ldap_port_t -p tcp 6360 # Secure

# Remove a port
sudo semanage port -d -t ldap_port_t -p tcp 3890

# List allowed ports
sudo semanage port -l | grep -E 'ldap_port_t|kerberos_port_t'

# Check for AVC denials (useful for troubleshooting)
sudo ausearch -m avc -ts recent
```

After changing port policy, restart SSSD:

```bash
sudo systemctl restart sssd
```

---

## 6. Verification Commands

```bash
# Check domain status
sssctl domain-status klldap

# Validate configuration
sudo sssctl config-check

# Test user and group resolution
getent passwd youruser
id youruser
getent group yourgroup

# Check Kerberos ticket after login
klist

# View SSSD logs
sudo journalctl -u sssd -f
```

---

## 7. Keycloak Integration & SPNEGO SSO

This section covers integrating your KLLDAP + Kerberos setup with **Keycloak** for
web-based SSO using SPNEGO (Kerberos).

### 7.1 Docker Networking & Volume Recommendations

For the best experience:

- Run both the **KLLDAP** and **Keycloak** containers on the **same Docker host** and
  preferably on the **same Docker network**.
- Share the keytab directory from KLLDAP to Keycloak as a read-only volume:

```yaml
# Example docker-compose snippet for Keycloak
services:
  keycloak:
    image: quay.io/keycloak/keycloak:latest
    volumes:
      - /path/to/klldap/data/keytab:/keytab:ro
    # ... rest of config
```

Inside Keycloak, the keytab will be available at `/keytab/keycloak-http.keytab`.

It holds `HTTP/<host>` for each host name saved on the Federation page. A new export
keeps the previous keys beside the new ones, so Keycloak still reads tickets made
before it; the hourly cleanup drops the older keys once `ticket_lifetime` plus
`renew_lifetime` have passed.

If the containers are on different machines, you will need to securely copy the keytab
and update the path in Keycloak.

### 7.2 Create a Dedicated Bind User (Recommended)

Instead of using the admin account, create a low-privilege user for Keycloak:

1. Create a new user in KLLDAP (e.g. `keycloak`).
2. Add this user to the **`lldap_strict_readonly`** group.

This user will be used by Keycloak for LDAP searches. It is much more secure than using
the admin account.

### 7.3 Web UI Flow (Federation Page)

1. **Go to Federation → Keycloak** in the web UI.
2. **Keycloak connection** (left card):
   - Fill in the **Keycloak URL**, the **Realm** to sign in to (usually `master`), the
     **Admin Username** and the **Admin Password**.
   - The admin password can come from `keycloak_options.admin_pass`
     (`LLDAP_KEYCLOAK_OPTIONS__ADMIN_PASS`). It is never saved.
   - **Host Names**: the names browsers reach Keycloak at, separated by spaces or
     commas. With none saved, `keycloak.<domain>`.
   - If Keycloak's certificate comes from a private CA, set
     `keycloak_options.ca_file` (`LLDAP_KEYCLOAK_OPTIONS__CA_FILE`) to a PEM file
     holding that CA. KLLDAP trusts its bundled Mozilla roots and the system's
     certificate store as well. When the test fails, the message gives the whole cause.
   - Click **Test Settings**, then **Save Changes**. The URL, the realm, the admin user
     and the host names are saved.
3. Once the test succeeds, the right card (**New realm**) becomes active.
4. Fill in:
   - **Realm Name** (suggested)
   - **KLLDAP URL** (e.g. `ldap://klldap:3890` or an external address)
   - **Sync Username** → the dedicated user you created in the `lldap_strict_readonly`
     group
   - **Sync Password**
   - Optional: **Enable HSTS** and **Enable Brute Force Protection**

   The KLLDAP URL, Sync Username and Sync Password are not saved. Fill them in again
   before each push.

   After you change the sync user's password, push each realm that uses it again.
   Until then, that realm's binds to KLLDAP fail.
5. Click the buttons:
   - **Export keytab** — writes `HTTP/<host>@REALM` for each saved host name into one
     keytab in the shared volume (`/data/keytab/keycloak-http.keytab`). Save the
     settings first: the export uses the saved names. If the file cannot be written,
     the export changes nothing: the keys and the file already there stay as they were.
   - **Dry run** — lists what a push would change.
   - **Push To Keycloak** — after a confirm, creates the realm in Keycloak, pre-configured
     with your KLLDAP as an LDAP + Kerberos User Federation provider, along with sensible
     mappers. A later push brings that realm up to date.

   After you change Host Names, these three buttons stay off until **Save Changes** succeeds.

> **Note**: After pushing, you will likely want to review and adjust settings inside
> the Keycloak admin console.

### 7.4 Browser Configuration for SPNEGO

For automatic Kerberos login in the browser:

#### Firefox

1. Go to `about:config`
2. Set the following preferences:
   - `network.negotiate-auth.trusted-uris` → `.example.com, keycloak.example.com`
   - `network.negotiate-auth.delegation-uris` → `.example.com, keycloak.example.com`

#### Chrome / Chromium / Edge

These browsers usually inherit SPNEGO settings from the operating system. On Linux you
can launch with:

```bash
google-chrome --auth-server-whitelist="*.example.com" \
              --auth-negotiate-delegate-whitelist="*.example.com"
```

### 7.5 Testing SPNEGO

Recommended test URL after logging into your desktop:

```
http://keycloak.example.com:8080/realms/your-realm/account
```

If everything is configured correctly, you should be logged in automatically without
entering credentials.

You can also test from the command line:

```bash
klist
curl -v --negotiate -u : http://keycloak.example.com:8080/realms/your-realm/account
```

---

## 8. Troubleshooting

### Common Issues and Solutions

| Symptom                                      | Likely Cause                              | Solution |
|---------------------------------------------|-------------------------------------------|----------|
| `SSSD is offline`                           | Connection refused or SELinux blocking    | Check network, firewall, and SELinux ports |
| `Permission denied` on LDAP connect         | SELinux blocking non-standard port        | Run `semanage port -a -t ldap_port_t -p tcp 3890` |
| Encryption type error (`AES256`)            | Keytab missing strong encryption types    | Regenerate keytab with `aes256-cts-hmac-sha1-96` |
| SPNEGO not working in browser               | Wrong hostname or Browser not configured  | Use matching hostname + configure Firefox `trusted-uris` |
| `Server HTTP/<name> not found in Kerberos database` | The client swapped the Keycloak host name for another name of the same address | Set `dns_canonicalize_hostname = fallback` in `krb5.conf`, as in 2.1 |
| `krb5_validate = true` breaks login         | No host keytab or incorrect permissions   | Create the host keytab ([4.1](#41-the-host-keytab)); after a key rotation, install the new keytab; or set `krb5_validate = false` |
| User lookup works but authentication fails  | Kerberos misconfiguration, or the user has no principal (`kerberosSync` off, or no password set since) | Verify `krb5.conf` and `krb5_server`; `docker exec klldap kadmin -k -t /data/kadm5.keytab -p admin/admin -q listprincs` |
| Keytab changes not picked up by Keycloak    | Keycloak cached old path / permissions    | Restart Keycloak after updating keytab |
| `groups: cannot find name for group ID`     | Group not present in LDAP or caching      | Create matching group in LDAP + clear cache |

### Useful Debug Commands

```bash
# Increase SSSD debug level temporarily
sudo sssctl debug-level 9
sudo systemctl restart sssd

# Check SELinux denials in real time
sudo ausearch -m avc -ts recent | tail -20

# Test raw LDAP connection
ldapsearch -x -H ldap://192.0.2.10:3890 -b "dc=example,dc=com" -s base

# Test Kerberos directly
kinit youruser@EXAMPLE.COM
klist
```

### Common Log Locations

- SSSD logs: `/var/log/sssd/`
- Journal: `journalctl -u sssd`
- Keycloak logs: inside the Keycloak container

---

## 9. Best Practices & Recommendations

- Use **LDAPS** or **StartTLS** in production, and `require_tls_for_bind` on the server.
- Deploy a **host keytab** and enable `krb5_validate = true`.
- Use dedicated, low-privilege bind accounts.
- Keep `enumerate = false` for performance.
- Rotate service keytabs from the Kerberos page's Devices tab, and install each new keytab at
  once ([kerberos.md](kerberos.md#principals)).
- Document your custom LDAP port usage clearly.
- Prefer `access_provider = ldap` over `permit` when possible for better access
  control.

---

## Appendix A: Quick Start Commands

```bash
# Apply configuration
sudo chmod 600 /etc/sssd/sssd.conf
sudo sssctl config-check
sudo systemctl restart sssd

# Allow custom LDAP port (SELinux)
sudo semanage port -a -t ldap_port_t -p tcp 3890

# Check everything
sssctl domain-status klldap && getent passwd testuser && klist
```

## Appendix B: Docker Compose Example (Keytab Sharing)

```yaml
services:
  klldap:
    image: aelieth/klldap:0.8.6
    volumes:
      - ./data:/data
      - ./krb5kdc:/var/kerberos/krb5kdc
    # ...

  keycloak:
    image: quay.io/keycloak/keycloak:latest
    volumes:
      - ./data/keytab:/keytab:ro
    environment:
      - KEYCLOAK_ADMIN=admin
      - KEYCLOAK_ADMIN_PASSWORD=${LLDAP_KEYCLOAK_OPTIONS__ADMIN_PASS}
    # ...
```

Make sure both containers can resolve each other (same Docker network is ideal).

### Key Customizations Explained

| Setting                              | Value                          | Reason |
|--------------------------------------|--------------------------------|--------|
| `default_realm`                      | `EXAMPLE.COM`                  | Your Kerberos realm |
| `dns_lookup_realm` / `dns_lookup_kdc`| `false`                        | Using IP addresses instead of DNS |
| `default_ccache_name`                | `KEYRING:persistent:%{uid}`    | Modern, session-friendly credential cache |
| `forwardable`                        | `true`                         | Allows credential forwarding (useful for SPNEGO) |
| `[realms]` section                   | Points to your KDC IP          | Required when not using DNS SRV records |
| `[domain_realm]`                     | Maps your domain to the realm  | Enables automatic realm detection |

## Summary

You now have a complete end-to-end configuration covering:

- SSSD (LDAP identity + Kerberos auth)
- SELinux port labeling
- Kerberos client (`krb5.conf`)
- Keycloak SPNEGO integration
- Docker volume sharing for keytabs
- Browser configuration

This setup enables seamless desktop login → automatic web SSO via Kerberos tickets.
