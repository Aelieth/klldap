# Scripting

Programmatically accessing KLLDAP can be done either through the LDAP protocol,
or via the GraphQL API.

## LDAP

Read queries about users and groups are supported: base, one-level and subtree
searches with the usual filters (`&`, `|`, `!`, equality, substring, presence,
`>=`/`<=` on timestamps, `memberOf`, `memberUid`), operational
attributes (`+`), the subschema and the root DSE, compare and whoami. Anything not
supported would be considered a missing feature or a bug. An equality filter on a list
attribute (`sshPublicKey`, or a custom attribute marked as a list) is refused with error 53
(*unwillingToPerform*), as in LLDAP: search by the user and read the attribute, or use a
presence filter. A substring filter on a list attribute is refused the same way. Attributes an
admin made can be filtered by equality, presence and substring; `>=` and `<=` on a custom date
are refused with error 53. A caller who cannot read the whole directory cannot filter on an
attribute marked not visible.

A substring filter ignores the case of letters: of every letter on MySQL and MariaDB, of the
letters of the database's locale on PostgreSQL, and of ASCII letters on SQLite. A letter
outside those matches only in the case the value has. `%` and `_` in a filter's text are
ordinary characters, not wildcards.

A date in a filter on `createTimestamp`, `modifyTimestamp` or `pwdChangedTime` is written in
LDAP's Generalized Time (`20261202193854Z`; a fraction is allowed, and the value ends in `Z` or
an offset such as `-0600`) or in RFC 3339 (`2026-12-02T19:38:54Z`). `>=` and `<=` compare
instants. `=` matches the span the value is written to: a value to the second matches that
whole second, and a value copied from an entry matches that entry. Anything else is refused
with error 53.

A user is disabled by membership of the built-in group `lldap_disabled`, which only an admin
changes; an admin cannot be in it. Two attributes report it, worked out from that group and never
stored. `loginDisabled` (eDirectory's name, which SSSD's `nds` account policy reads) is `TRUE` on
a disabled user and absent on any other. `accountEnabled` is `FALSE` on a disabled user and
`TRUE` on any other, for an application that reads an "enabled" flag, such as Keycloak. Both are
returned only when a search names them, to anyone who may read the entry, the user included.
Nobody writes them: an LDAP Modify of either is refused with error 53. In a filter,
`(loginDisabled=TRUE)` and `(accountEnabled=FALSE)` match the disabled users and
`(accountEnabled=TRUE)` the others; `1` and `yes` count as `TRUE`, and for `accountEnabled`, `0`
and `no` count as `FALSE`. Any other value matches nobody. `(accountEnabled=*)` matches every user
and `(loginDisabled=*)` the disabled ones. In GraphQL the same state is a user's `isDisabled`.

Writes are supported for the common administrative operations:

- `ldapadd` a user under `ou=people` (`inetOrgPerson`; `mail`, `cn`, `givenName`,
  `sn`, `userPassword`, POSIX numbers, `sshPublicKey`, `kerberosSync`, custom
  attributes) or a group under `ou=groups` (`groupOfUniqueNames`/`posixGroup`,
  `gidNumber`, custom attributes). A list attribute keeps every value given; an
  attribute named twice is refused. Read-only and unknown attributes are skipped with
  a warning; the user's OU comes from the DN.
- `ldapmodify` on a user: replace/add/delete `mail`, `cn`, `givenName`, `sn`,
  `jpegPhoto`, `sshPublicKey`, and replace `userPassword` (self, admin, or a
  password manager for non-admins). `ou` is changed through GraphQL, not LDAP.
- `ldappasswd`, the password-modify extended operation (RFC 3062), same rules.
- `ldapdelete` of a user or group (admin).

Group membership, OUs and POSIX settings are managed through GraphQL. Meta-queries
about the server beyond the root DSE and subschema are out of scope. Anonymous bind
is not supported.

What the root DSE lists is what the server serves, and nothing else:

- **LDAP version 3 only.** A version 2 bind is answered with error 2 (*protocolError*), and the
  connection stays open for a version 3 bind.
- **No SASL.** A SASL bind, whatever its mechanism, is answered with error 7
  (*authMethodNotSupported*), and the root DSE lists no SASL mechanism. Bind with a name and a
  password.
- **Three request controls:** paged results (`1.2.840.113556.1.4.319`, RFC 2696), ManageDsaIT
  (`2.16.840.1.113730.3.4.2`), which changes nothing here, as the directory holds no referrals,
  and Attribute Scoped Query (ASQ, `1.2.840.113556.1.4.1504`). Any other control marked critical
  is refused with error 12 (*unavailableCriticalExtension*); one that is not marked critical is
  ignored. ASQ is served on base searches targeting a group's DN with source attribute `member` or
  `uniqueMember`, returning the matching member entries (always including `objectClass`) under the
  caller's normal access control and composing with paged results; an unsupported critical ASQ
  shape or non-search op returns error 12 (non-critical unsupported shapes are ignored), malformed
  ASQ values return error 2 (*protocolError*), and missing, non-group or invisible bases return
  error 32 (*noSuchObject*). Paged searches serve pages from a snapshot captured on the first page
  (later pages reflect entries as of that first page), re-check the bound user's access rights on
  each continuation, and clear any active pages on Bind, StartTLS, Unbind or disconnect. Each
  connection may hold at most 4 active paged searches (error 53, *unwillingToPerform*, beyond 4)
  and at most 10,000 buffered entries across them (error 11, *adminLimitExceeded*, beyond 10,000).
  Search requests also enforce `sizelimit`, returning error 4 (*sizeLimitExceeded*) when truncated
  (`Compare` is unaffected).
- **Three extended operations:** password modify, "Who am I" and, where it is on, StartTLS. Any
  other is answered with error 2.
- **No rename.** A ModifyDN request is answered with error 53 (*unwillingToPerform*).
- **A message the server cannot decode** ends the connection, after a notice of disconnection
  with error 2.

## `lldap-cli`

The community CLI [Zepmann/lldap-cli](https://github.com/Zepmann/lldap-cli) works
against KLLDAP unmodified (its exact request shapes are replayed in the test suite).
The photo type is listed as `JPEG_PHOTO`, as LLDAP lists it, and `AVATAR` is accepted as
input too. The built-in names differ: KLLDAP lists `displayname`, `firstname` and
`lastname`, and takes `display_name`, `first_name` and `last_name` only as aliases. So
`user attribute values <user> display_name` prints nothing, `user update set <user>
display_name <value>` sets the value but reports that the name is not part of the user
schema, and `user update clear <user> last_name` is refused as unset. Use the listed names.

## GraphQL

The best way to interact with KLLDAP programmatically is via the GraphQL
interface. You can use any language that has a GraphQL library (most of them
do), and use the [GraphQL Schema](../schema.graphql) to guide your queries.

Beyond LLDAP's users, groups, attributes and object classes, the schema exposes:

- OUs: `listOus`, `createOu`, `deleteOu`, `changeUserOu`, `changeGroupOu`.
  Deleting an OU that holds users or groups needs `members`. `MOVE` moves the users
  to `people` and the groups to `groups`. `REFUSE` refuses the delete while the OU
  holds any. There is no third value. A call that gives neither, while the OU is not
  empty, is refused. The error names both choices:

      Internal error: `OU '{ou}' is not empty (users: {}, groups: {}): send members: MOVE to move them to people and groups, or move them out first; members: REFUSE, or no members, refuses`

  A built-in OU is refused:

      Internal error: `Cannot delete built-in OU 'people', 'groups', or 'All'`

  A primary OU that still has secondary OUs is refused:

      Internal error: `Cannot delete primary OU '{ou}' because it still contains secondary OUs. Delete the secondary OUs first.`

  The moves, the drop of the OU's policy and the delete happen together or not at all.
  `deleteUser`, `deleteGroup` and `deleteOu` answer with `ok`, `warnings`, `moved`,
  `removed`, `retired` and `policies`. `retired` is the uidNumbers and gidNumbers that
  are not given again. The pages show those lines. An LDAP delete of a user or a group
  builds its result text from the parts labelled `removed`, `retired` and
  `warning`. Each part is its label, a space, and its items joined by `, `.
  Empty parts are left out, and the parts are joined by `; `. A user's `removed`
  items are `user {id}` and `{id} from {group}` for each group; `retired` is
  `uidNumber {n}`. One example: `removed user t2tmp-a, t2tmp-a from t2tmp-group; retired uidNumber 10012`.
  That text does not carry `moved` or `policies`.
  `deleteOutcome` asks for the same outcome without deleting. The pages show it before
  they act. Name exactly one of `userId`, `groupId` and `ou`. None, or two, answers
  `Name exactly one of userId, groupId and ou`. Anyone but an admin gets
  `Unauthorized delete outcome`.
- POSIX: `posixSettings`, `setPosixSettings`, and the bulk re-assignment mutations
  (`reassignUserUidNumbers`, `reassignUserGidNumbers`, `reassignUserHomedirectories`,
  `reassignUserLoginshells`, `reassignGidNumbers`).
  A high-water mark is kept for uidNumbers and one for gidNumbers. A new automatic
  number is the next one above its mark. Only a number inside the configured range
  raises the mark. Saving the settings warns, and does not refuse, when the next
  number would be above the maximum:

      The next automatic {uidNumber|gidNumber} would be {next}, above the maximum {max}: numbers once given are not given again

  When the users' default gidNumber belongs to a group, the save warns:

      The users' default gidNumber {gid} belongs to group {name}

  When the checks cannot run, the save still stands and warns:

      The settings are saved; their checks could not run: {e}

  Widening the range later over a retired number that sat outside the old range can
  give that number again. A create when the range is full is refused:

      Internal error: `No available {uidNumber|gidNumber} in range {start}-{max}: numbers once given are not given again`

  Removing a uidNumber never frees it for the allocator: the next automatic number
  stays above the mark. A number set by hand is checked only against the numbers users
  hold now, so an admin may set a removed uidNumber again by hand.

  A new group never gets the users' default gidNumber, nor a number a user holds as
  its own gidNumber. KLLDAP's built-in groups get no automatic gidNumber; to number
  one, see the SSSD guide's [POSIX groups](SSSD_LDAP_Kerberos_Setup_Guide.md#42-sudo-rules) bullet.
  `reassignUserUidNumbers` and `reassignGidNumbers` are the admin's explicit mass
  renumber. Each raises its mark to the highest number it gives.
  `reassignGidNumbers` skips the users' default gidNumber, and it numbers KLLDAP's
  own groups too. `reassignUserGidNumbers` sets every user to the one configured
  gidNumber and does not raise a mark. `reassignUserHomedirectories` and
  `reassignUserLoginshells` do not hand out numbers.
  The page warns before a number reassign. For user uidNumbers:

      This will reassign all user uidNumbers using the configured range. Files on disk keep the old numbers, so they no longer match their owners.

  For user gidNumbers:

      This will reassign all user gidNumbers using the configured value. Files on disk keep the old numbers, so they no longer match their owners.

  For groups:

      This will reassign the gidNumber of every group, KLLDAP's own included, using the configured range. Files on disk keep the old numbers, so they no longer match their owners.

  The mutation's own `warnings` stay empty for those reassign actions. The two that
  do not hand out numbers warn only:

      This will reassign the homeDirectory to every user.

      This will reassign the loginShell to every user.
- Kerberos: `kerberosInfo` (whether Kerberos is enabled and the realm's state; the key a
  synced user's password is sealed to comes only from a start, see below and
  [kerberos.md](kerberos.md)), `exportKeytabForKeycloak` (no argument: the saved target's
  host names, one keytab).
- Keycloak: `keycloakSuggestedConfig`, `keycloakConfig`, `testKeycloakConnection`,
  `saveKeycloakConfig`, `pushRealmToKeycloak`.
- Event log (admin-only): `logs(filter, limit, beforeId, afterId)` for rows,
  `logSummary(filter, groupBy, limit)` for counts, `logActivity(actor, kinds, since)` for
  one account — see [logging](logging.md).

`setUserPassword(userId, password)` sets a password over the API. An admin may set
anyone's, a password manager may set a non-admin's, and a user may set their own.
The server runs the OPAQUE registration itself, so nothing but the OPAQUE record is
stored, and the KDC principal is updated when the user has `kerberosSync` on. A
password shorter than the user's minimum (8 by default) is refused. Send
mutations by POST: a mutation sent by GET is refused. Queries may use GET. Use the
API over HTTPS only.

A new password must have at least the user's minimum number of characters (8 by
default; the OU policy item `password-min-length`, see [policies.md](policies.md#password-length)),
with no NUL character (U+0000), wherever the server sees its text:
`setUserPassword`, the LDAP password doors, and a synced user's web pages and
`lldap_set_password`. A shorter one is refused and nothing is written. For a user
without sync, the web pages and `lldap_set_password` check the user's minimum (8 by default)
themselves, and refuse a password with a NUL character.
`lldap_set_password` needs a password, from `--password` or `LLDAP_USER_PASSWORD`, and
refuses an empty one before it sends anything. `--bypass-password-policy` skips the minimum
length only (8, and the user's minimum from the register start), never the empty or NUL
check. For a user with `kerberosSync` the server still refuses a shorter password at the
finish; for a user without sync, the minimum is checked by the web pages and
`lldap_set_password` only.

The register start, `/auth/opaque/register/start`, answers the user's minimum in the optional
field `password_min_length` (a number of characters), for every user, beside OPAQUE's own
fields and, for a user with `kerberosSync`, `kerberos_envelope_key`. A script or client that
sets a password through the start and the finish should refuse a shorter password before it
sends the finish: for a user without sync the server never sees the password, so this check is
the only one. A client that ignores the field keeps today's check of 8, so for a user without
sync it lets a password under a higher minimum through. When the user's policy cannot be
read, the start is refused (400) with "the password policy could not be read; try again".

The finish, `/auth/opaque/register/finish`, is taken once, within two minutes of its start,
and only with the bearer token the start was sent with. A second finish for one start, one
with another token, and a late one are refused (401); the client makes a new start. For a
user with `kerberosSync` the envelope's OAEP label is
`klldap-kerberos-envelope-v2:<user id in lower case>:<server_data>`, with `server_data` as
the start answered it, so an envelope opens only for its own start; a Rust client gets the
whole finish from `lldap_auth::kerberos_envelope::finish_with_envelope`.

A user's own reset of their second factor (`resetOwnMfa`) needs a proof of the password that
only the OPAQUE sign-in's finish mints, asked with `"mfaResetProof": true` ([mfa.md](mfa.md)).

`lldap_set_password` given `--admin-password` signs in at `/auth/opaque/login/start` and
`/finish` as the web login does, so the admin's password does not reach the server; for an
admin with a second factor it takes the code from the environment variable
`LLDAP_ADMIN_TOTP_CODE` when that is set (six digits, or the tool stops before it signs in
again), else reads it from its terminal (one line of standard input), and signs in again with
it, and an admin who must still enroll one is refused, as before. That
login asks for the envelope key, and the tool seals a synced user's new password only to the
key the login bound. Given `--token`, it seals to the key as the start answers it; nothing
binds the key then, so give it an `https://` URL. A script asks for the key with
`"kerberos_envelope_key": true` in the login start's body. The answer then carries
`kerberos_envelope_key`, and the client finishes the login in the OPAQUE context
`klldap-kerberos-envelope-key-v1:` followed by the 32 bytes of SHA-256 of that text, or by
`none` when the answer has no key; a login finished in another context fails at the client. A
Rust client gets the finish from `lldap_auth::login::finish_bound`, and tells
`finish_with_envelope` which key it may seal to (`SealTo::Bound` with the key its login bound,
or `SealTo::Answered`).

### Getting a token

You'll need a JWT (authentication token) to issue GraphQL queries. Your view of
the system will be limited by the rights of your user. In particular, regular
users can only see themselves and the groups they belong to (but not other
members of these groups, for instance).

#### Manually

Log in to the web front-end of KLLDAP. Then open the developer tools (F12), find
the "Storage > Cookies", and you'll find the "token" cookie with your JWT.

![Cookies menu with a JWT](cookie.png)

#### Automatically

The easiest way is to send a json POST request to `/auth/simple/login` with
`{"username": "john", "password": "1234"}` in the body.
Then you'll receive a JSON response with:

```
{
  "token": "Yh6RJV...",
  "refreshToken": "dww5jwU...",
}
```

### Using the token

You can use the token directly, either as a cookie, or as a bearer auth token
(add an "Authorization" header with contents `"Bearer <token>"`).

The JWT is valid for 1 day (unless you log out explicitly).
A token from a password-reset link lives five minutes, as the link's cookie does, is taken only
by the register start and finish of its user's password, and ends when that finish sets the
password, together with every other session of that user, its access and refresh tokens (at
once on that server, and on every other server that shares the database at the token's next
use). Anywhere else, GraphQL included, it is answered as an invalid token (401
`Invalid JWT`).
You can use the refresh token to query `/auth/refresh` and get another JWT. The
refresh token is valid for 30 days.

### Testing your GraphQL queries

You can go to `/api/graphql/playground` to test your queries and explore the
data in the playground. You'll need to provide the JWT in the headers:

```
{ "Authorization": "Bearer abcdef123..." }
```

Then you can enter your query, for instance:

```graphql
{
  user(userId:"admin") {
    displayName
    ou
    sshPublicKeys
  }
  groups {
    id
    displayName
    users {
      id
      email
    }
  }
}
```

The schema is on the right, along with some basic docs. As an admin, the event log is one
query away:

```graphql
{
  logs(filter: {kinds: [BIND], success: false}, limit: 20) {
    timestamp
    actor
    peer
    detail
  }
  logSummary(filter: {kinds: [BIND, LOGIN], success: false}, groupBy: [ACTOR]) {
    actor
    count
    last
  }
}
```
