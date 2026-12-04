# Upgrading

What to check in an application when it moves to a release with changes
under "### Breaking" in RELEASE.md. Releases that are not listed need no
change.

## v0.13.0

### `logix.TagServer.CheckRead` runs without the database's lock

Before v0.13.0 the function given to `CheckRead` was called with the tag
database locked for reading, and it was documented that it must be quick
and must not call the TagServer's methods. From v0.13.0 it is called
without the lock, as `CheckWrite` is.

- A check may now call `Get`, `Set` and the other methods of its
  TagServer; before, such a call could deadlock.
- Writes from other sessions and the application's `Set` run while a
  check runs. A check that needs a consistent view of several tags reads
  them itself (`Get`), and the read it allows is served with the tag's
  data as it is after the check, not as it was when the check started.
- A check that takes time holds only the session of the request it is
  asked for: the originator's request waits for it within its own
  timeout, and other sessions are served meanwhile.
- A success returned after the server closed or the request's connection
  ended serves nothing: the request is answered with general status 0x10
  (device state conflict).

A check that only reads state of its own that does not change while the
server runs (for example a map of access rights built before `Serve`)
needs no change.
