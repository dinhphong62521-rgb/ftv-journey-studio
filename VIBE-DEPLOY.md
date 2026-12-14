# FTV Journey Studio V1.66 - Vibe Host runtime fix

## What changed
- The original ZIP stored all six files with Unix mode 0600. The Dockerfile copied them as root but ran Python as UID/GID 10001. This reproduces the permission error under that UID.
- Code now lives in `/opt/ftv` (0755 directory, 0644 files) with a fixed absolute startup command. Existing default SQLite storage stays at `/app/data/ftv-messages.sqlite3`.
- The runtime user remains 10001:10001. The image checks code readability, Python syntax and default data-directory write access during build, after switching to that user. The Docker health check requests `/health` on the configured port.
- No modifications to the uploaded HTML, Python application/authentication or PNG assets. No database included. No Docker Compose. `.dockerignore` keeps unrelated files and secrets out of the build context.

## Environment variables
| Name | Value / meaning |
|---|---|
| FTV_ADMIN_PASSWORD | A private random password of 12-200 characters, required when initializing an empty accounts table. Does not reset an existing account. Never store in GitHub or this ZIP. |
| PORT | 8080 by default. Use the port supplied by Vibe Host if different. |
| FTV_DB | Existing absolute SQLite database path, e.g. `/app/data/ftv-messages.sqlite3`. Keep existing value unchanged if already configured. |
| FTV_PUBLIC_ORIGIN | Public HTTPS origin (e.g. `https://journey.example.com`), no path or trailing slash; used for public share links and social metadata. |

This version is Python + SQLite; do not create a new PostgreSQL database or set DATABASE_URL expecting it to work. Use one active writer/application instance per SQLite file; avoid concurrent deployment replicas sharing the same writable volume unless the platform guarantees safe SQLite storage and orchestration. SQLite WAL requires filesystem locking and shared-memory support.

## Safe deployment
1. Back up the existing persistent SQLite database using a consistent SQLite backup; do not copy a live WAL database file alone. Also retain the original configuration and volume mapping. Do not remove the old volume.
2. In Vibe Host choose this ZIP (Dockerfile at archive root) or the reviewed GitHub branch. Do not switch the production branch before approval.
3. Keep the existing persistent storage mount and FTV_DB. Mount the data directory at `/app/data` for the default path, not at `/opt/ftv`. If FTV_DB was previously customized, keep that exact path and ensure its parent directory and SQLite sidecar files are writable by UID/GID 10001. Do not create a new empty database by accident.
4. Make sure the volume is persistent between deploys. A directory created in the image alone is not persistent. An existing mounted volume overrides image permissions; Vibe Host support may need to assign appropriate ownership/access to UID/GID 10001. Never apply chmod 777 or run the app as root to bypass this.
5. Set/retain the variables above. Use the Dockerfile CMD (`python /opt/ftv/server.py`); remove an obsolete custom startup command pointing at `/app/server.py`. Health check path `/health`, port as configured.
6. Deploy first on a test instance with a separate test database. Do not attach the production SQLite volume to the test instance. Verify GET /health returns HTTP 200 and {"ok": true}, sign in and create a test record. Restart and confirm data persists.
7. Review/approve before production deployment. On production, verify existing data and account access after deployment; keep backups for rollback. If Permission denied persists, ask Mắt Bão to verify actual runtime UID/GID, volume mount paths, directory traversal and file permissions.

## Validation status
- Reproduced original 0600 read failure as UID/GID 10001 on Linux.
- Tested fixed source permissions and ran the Python app with UID/GID 10001 (Python 3.13.5, not Docker).
- HTTP health GET/HEAD, HTML, favicon, social image, unauthenticated API rejection, admin login, workspace read, calendar-note write, product and itinerary write: passed on disposable SQLite.
- Restart with another bootstrap password: original account and test data retained. SQLite file mode 0600 and UID/GID 10001. Invalid short password rejected. Unwritable data directory failed with diagnostic.
- Docker daemon and Podman are unavailable here; actual Python 3.12 image build/run and Vibe Host runtime/mount are not verified. Browser navigation to the local server was blocked by this environment; the standalone HTML preview is unchanged but not an end-to-end browser test. No production deployment or database operation performed.

## V1.67 - Notifications shared itinerary viewer
- Added View itinerary to each conversation header and message in the staff inbox. The modal uses the immutable shared snapshot associated with the conversation token, not the current workspace itinerary.
- The existing authenticated `/api/admin/{token}` response now includes the client-safe shared itinerary and timestamp. The existing Notifications permission is required; guest API behavior and stored data are unchanged. No migration or new environment variables required.
- No sample conversations are present in the deployment ZIP. The separate standalone preview contains two illustrative conversations.
- Keep the existing SQLite database, persistent volume and environment variables. Deploy to staging and verify old conversations before updating production.
