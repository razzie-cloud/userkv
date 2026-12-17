# UserKV development

Read README.md for the private API, startup and validation commands. This is
an independent Go repository. Keep platform wiring in the parent and infra.

- Verify the original Gateway PASETO. Keep the identity fixture synchronized
  with Access Gateway's TestIdentityWireFixture. Never log assertions or values.
- Only signed sub and aud select the user and writer. Never grant write access
  through a read scope. Preserve JSON bytes and conditional writes.
- Lock each user before checking versions and quotas across all apps. Read
  scope and data together. Append migrations and test with disposable PostgreSQL.
- Keep discovery refresh independent of request traffic and probes free of I/O.
