# LDAP Search Filters

This reference documents every LDAP search filter attribute supported by `klldap`, its matching rule, entry kind, and supported filter operations. It is derived directly from `BUILTIN_ATTRIBUTES` in `crates/ldap/src/search/compiler.rs`.

## Entry Kinds and Filter Compilation

A search compiles the client's LDAP filter against the caller's `PublicSchema` separately for users and groups:

- **Users** (`ou=people,...` and custom OUs) and **Groups** (`ou=groups,...` and custom OUs) each resolve attributes in their own entry kind.
- An attribute that belongs only to the other entry kind (for example `(uid=bob)` on a group search, or `(memberUid=bob)` on a user search) compiles to `False` on every operator with no warning.
- An unknown attribute, or a custom attribute hidden from a restricted caller (`is_visible = false`), compiles to `False`.
- Boolean combinators simplify eagerly: `And` containing `False` simplifies to `False`, `Or` containing `True` simplifies to `True`, and double `Not` collapses. When a compiled filter simplifies to `False`, the database query for that entry kind is skipped.

## Object Classes (`objectClass`)

| Entry kind | Built-in classes | Admin-added classes | Conditional classes |
| --- | --- | --- | --- |
| Users | `top`, `person`, `inetOrgPerson`, `ldapPublicKey` | `extra_user_object_classes` | `posixAccount` (present and matched when the user carries `uidNumber`) |
| Groups | `groupOfUniqueNames`, `groupOfNames` | `extra_group_object_classes` | `posixGroup` (present and matched when the group carries `gidNumber`) |

- User classes match only user entries and compile to `False` on groups; group classes match only group entries and compile to `False` on users.
- `(objectClass=*)` matches all entries.

## Built-in Searchable Attributes

| Canonical / Wire Names & Aliases | Entry Kind | Matching Rule | `=` | `=*` | `*` (Substring) | `>=` / `<=` | Notes |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `objectClass` | Users, Groups | `Exact` (case-insensitive class name) | Yes | Yes | Refused (53) | Refused (53) | Scoped to entry kind; `posixAccount` / `posixGroup` require `uidNumber` / `gidNumber` |
| `dn`, `distinguishedName`, `entryDN` | Users, Groups | `Dn` | Yes | Yes | Refused (53) | Refused (53) | Accepts full DN under base DN or plain RDN value |
| `uid`, `userid`, `user_id`, `id` | Users | `CaseIgnore` | Yes | Yes | Yes | Refused (53) | Primary user identifier |
| `mail`, `email` | Users | `CaseIgnore` | Yes | Yes | Yes | Refused (53) | Indexed lowercase column |
| `cn`, `displayName`, `display_name`, `commonName` | Users, Groups | `CaseIgnore` | Yes | Yes | Yes | Refused (53) | Display name on users; group name on groups |
| `gecos` | Users | `CaseIgnore` | Yes | Yes | Yes | Refused (53) | Backed by user `displayName` |
| `krbPrincipalName`, `krb_principal_name` | Users | `CaseIgnore` | Yes | Yes | Yes | Refused (53) | Kerberos principal column, matched case-insensitively |
| `entryUUID`, `uuid` | Users, Groups | `Uuid` | Yes | Yes | Refused (53) | Refused (53) | Malformed UUID returns error `Other` (80) |
| `createTimestamp`, `creationdate`, `creation_date`, `creationTimestamp` | Users, Groups | `Date` | Yes | Yes | Refused (53) | Yes | Generalized Time or RFC 3339; equality matches operand precision span (`>= 1us`); malformed compiles to `False` |
| `modifyTimestamp`, `modifieddate`, `modified_date`, `modifydate` | Users, Groups | `Date` | Yes | Yes | Refused (53) | Yes | Generalized Time or RFC 3339; equality matches operand precision span (`>= 1us`); malformed compiles to `False` |
| `pwdChangedTime`, `passwordmodifieddate`, `password_modified_date` | Users | `Date` | Yes | Yes | Refused (53) | Yes | Generalized Time or RFC 3339; malformed compiles to `False` |
| `memberOf`, `isMemberOf` | Users | `Dn` | Yes | Yes | Refused (53) | Refused (53) | Group DN or plain group name; `=*` matches users in at least one group; Users-only (`False` on groups) |
| `member`, `uniqueMember`, `memberUid` | Groups | `Dn` | Yes | Yes | Refused (53) | Refused (53) | User DN or plain user id; Groups-only (`False` on users) |
| `groupid`, `group_id` | Groups | `Integer` | Yes | Yes | Refused (53) | Refused (53) | Numeric group primary key; non-integer compiles to `False` |
| `loginDisabled` | Users | `CaseIgnore` | Yes | Yes | Yes | Refused (53) | Synthesized from `lldap_disabled` group (`true`/`1`/`yes`, `=*`, or substring against `"TRUE"`) |
| `accountEnabled` | Users | `CaseIgnore` | Yes | Yes | Yes | Refused (53) | Synthesized inverse of `lldap_disabled` (`true`/`1`/`yes`, `false`/`0`/`no`, or substring against `"TRUE"`/`"FALSE"`) |
| `sudoHost` | Users | `CaseIgnore` | Yes | Yes | Yes | Refused (53) | Synthesized from `lldap_sudohost` group (`*`/`all`/`true`/`1`, `=*`, or substring against `"ALL"`) |

## Built-in EAV and Admin-Added Custom Attributes

All built-in EAV attributes (`givenName`/`firstname`, `sn`/`lastname`, `uidNumber`, `gidNumber`, `homeDirectory`, `loginShell`, `sshPublicKey`, `jpegPhoto`/`avatar`, `kerberosSync`, `ou`/`organizationalUnit`) and admin-added custom attributes resolve from the caller's `PublicSchema`:

| Attribute Type | Matching Rule | `=` | `=*` | `*` (Substring) | `>=` / `<=` | Notes |
| --- | --- | --- | --- | --- | --- | --- |
| `String` (single) | `CaseIgnore` | Yes | Yes | Yes | Refused (53) | Case-insensitive equality and substring |
| `Integer` (single) | `Integer` | Yes | Yes | Refused (53) | Refused (53) | Non-integer operand compiles to `False` |
| `DateTime` (single) | `Date` | Yes | Yes | Refused (53) | Refused (53) | Accepts Generalized Time and RFC 3339; malformed operand compiles to `False` |
| `Avatar` (single) | `Exact` | Yes | Yes | Refused (53) | Refused (53) | Invalid base64/image operand compiles to `False` |
| Any list (`is_list = true`) | — | Refused (53) | Yes | Refused (53) | Refused (53) | List attributes support presence (`=*`) only |

## Unsupported Filter Forms

- Approximate match (`~=`) and extensible match (`:=`) are refused with LDAP result code `53` (`UnwillingToPerform`).

## Visibility and Schema Freshness

- Full-read callers (admins and `lldap_strict_readonly` / bind accounts) read the schema through a 5-second timed copy invalidated immediately on local schema or POSIX settings mutations.
- Restricted callers (regular users) always read fresh schema visibility directly from SQL for both filter compilation and attribute stripping, so hiding a custom attribute takes effect immediately.
