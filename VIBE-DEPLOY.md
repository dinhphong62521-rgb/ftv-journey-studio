# FTV Journey Studio V1.68 - PostgreSQL storage

## Important: preserve existing data first
This release changes the live storage engine from SQLite to PostgreSQL. Merely linking a database in the Vibe Host panel did not connect V1.67, which used SQLite at FTV_DB (default /app/data/ftv-messages.sqlite3). A new container may not retain that file.

Disable automatic production deployment until recovery, migration and staging checks are complete. Ask Vibe Host support to retain old containers, volumes and snapshots and export a consistent SQLite backup, including WAL data. Also back up PostgreSQL. Do not upload backups, database passwords or .env files to the public GitHub repository. Do not mount an empty directory over a legacy database.

## Environment variables (website panel, not the database panel)
| Variable | Setting |
|---|---|
| DATABASE_URL | PostgreSQL internal connection URI, provided privately via Vibe Host. Required; no SQLite fallback. Rotate any password previously disclosed. |
| FTV_ADMIN_PASSWORD | Private 12-200 character password. Required only for explicitly approved empty initialization. Existing account passwords are not reset. |
| FTV_ALLOW_EMPTY_INIT | Leave unset by default. Set to 1 only if intentionally starting a new workspace AFTER recovery has been assessed. Remove after first successful initialization. |
| FTV_PUBLIC_ORIGIN | Public HTTPS origin of the website, without a path. |
| PORT | 8080 unless Vibe Host assigns a different port. |

The app creates an isolated ftv schema in the specified PostgreSQL database. The database user must have permission to create that schema and to read/write its tables. FTV_DB is no longer used for live storage. No credentials belong in HTML, Dockerfile, GitHub or logs. Keep external database access disabled where possible.

## Restore / migration (before first production startup)
1. Arrange an offline consistent SQLite backup from the last working deployment. Keep the original safe and obtain a fresh backup of any other surviving data. If multiple copies contain different changes, have an operator reconcile them before importing.
2. Stop application writes during migration. Use a trusted environment with Python 3.12, the same internal database access as Vibe Host, and the backup mounted read-only. Install requirements.txt. Set DATABASE_URL securely through its environment (never paste into shared shell history or the repository).
3. Read-only source validation: python migrate_sqlite.py /path/to/backup.sqlite3
4. Import into an EMPTY destination ftv schema: python migrate_sqlite.py /path/to/backup.sqlite3 --apply
5. Review the printed per-table counts against the source; verify representative bookings, products, supplier data, account logins, share links and messages. Sessions are deliberately not imported, so staff must sign in again. The script preserves IDs, password hashes, workspace revisions, snapshots and message history. It checks SQLite integrity and refuses to overwrite a nonempty target. The import is transactional; no automatic merge or destructive reset is provided.
6. If no SQLite backup can be recovered, do not claim old data was restored. Only with the owner's approval set FTV_ALLOW_EMPTY_INIT=1 for a new workspace or arrange a reviewed import of any surviving JSON backup. The existing app's workspace JSON import replaces workspace content and is not a full account/message restore.

## Deploy
Use the single Dockerfile; no Compose. Code remains under /opt/ftv, running as UID/GID 10001 with source files 0644. Startup command: python /opt/ftv/server.py. Health Check: /health, container port from PORT (default 8080). A successful GET returns {"ok":true,"database":"postgresql","connected":true}; failure returns HTTP 503. Health checks do not expose credentials. Do not attach the live SQLite volume to a disposable staging instance.

First deploy to staging with a separate test database. Verify account access, saved records, message snapshots, API permissions, stale revision conflicts, and data surviving restart/redeploy. Then migrate the production backup and deploy with the production DATABASE_URL. Keep old backups. Once verified, enable automatic GitHub deployment if desired. A rollback to V1.67 would use SQLite, not the new PostgreSQL records; do not roll back blindly or operate both engines as competing sources of truth.

## Testing
Run python -m py_compile server.py auth.py database.py migrate_sqlite.py tests/test_postgres.py. For integration tests, install requirements.txt and set FTV_TEST_DATABASE_URL to a fresh disposable PostgreSQL database named ftv_test*. Run python tests/test_postgres.py. It refuses an existing FTV schema or a database without that prefix. Never point tests at company data. GitHub Actions uses a disposable PostgreSQL 16 service, not production credentials.

Local preparation validated Python syntax and packaging; actual PostgreSQL and Docker runtime are not available in the preparation environment. Integration tests must pass before production rollout. The frontend is unchanged from V1.67; Notifications still opens the exact shared itinerary snapshot.
