# Asking KLLDAP for POSIX identities

For a machine that turns directory numbers into names: an NFS server, SSSD,
or a file server.

## Bind once, as a reader

Bind as a member of `lldap_strict_readonly`, not as an admin. Keep that
connection open and reuse it. A bind on every request costs more than the read.

## Two searches

Load the directory in two searches from the directory base, so a custom OU
is included.

- Users: `(objectClass=posixAccount)`, asking for `uid`, `uidNumber`,
  `gidNumber`, `cn`, `displayName` and `memberOf`.
- Groups: `(objectClass=posixGroup)`, asking for `cn`, `gidNumber` and
  `member`.

A group has no `gidNumber` until one is set, and until then this search
leaves it out.

A user's groups come from `memberOf` in the first search. Do not look each
user up again.

## One entry

By number: `(&(objectClass=posixAccount)(uidNumber=N))`, and the same shape
for a group with `gidNumber`. When you already hold an entry's DN, search
that DN with base scope.

## Changed since

`(modifyTimestamp>=T)` returns the users and groups made or edited since T.
A membership change moves the group's date, not the user's. A deleted entry
does not show, and deleting a user does not move its groups' dates, so reload
everything from time to time. T is Generalized Time (`20261202193854Z`) or
RFC 3339.

## The same person after a rename

`entryUUID` stays the same when a user or a group is renamed or moved to
another OU. It is an operational attribute: ask for it by name.

## What a number means

A number KLLDAP gives automatically is never given again. A number set by
hand can be one that was used before, so files and ACLs that carry it would
then belong to the new holder. Store numbers, show names, and never read a
directory that did not answer as "this identity is gone".
