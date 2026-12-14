"""Offline, one-way migration from a consistent SQLite backup to an EMPTY FTV PostgreSQL schema."""
import argparse
from pathlib import Path
import sqlite3
import database as db

# Keep explicit column ordering; preserve IDs, hashes, share tokens and revisions.
COLUMNS = {
    'accounts': 'id username name role permissions active salt password_hash created last_login',
    'account_logos': 'account_id logo',
    'workspace': 'section value revision',
    'shares': 'token snapshot title code client created',
    'messages': 'id token sender body created seen',
    'share_reuse': 'account_id digest token',
}
OPTIONAL = {'account_logos', 'share_reuse'}


def migrate(path, apply=False):
    path = Path(path).resolve(strict=True)
    # The source is opened read-only; the caller must supply a consistent SQLite backup.
    with sqlite3.connect(path.as_uri() + '?mode=ro', uri=True) as source:
        source.execute('PRAGMA query_only=ON')
        source.execute('BEGIN')
        if source.execute('PRAGMA quick_check').fetchall() != [('ok',)]:
            raise ValueError('SQLite integrity check failed.')
        tables = {r[0] for r in source.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        missing = set(COLUMNS) - tables - OPTIONAL
        if missing:
            raise ValueError('Required SQLite tables are missing: ' + ', '.join(sorted(missing)))
        counts = {}
        for table, columns in COLUMNS.items():
            if table not in tables:
                counts[table] = 0
                continue
            source.execute('SELECT ' + ','.join(columns.split()) + ' FROM ' + table + ' LIMIT 0')
            counts[table] = source.execute('SELECT count(*) FROM ' + table).fetchone()[0]
        if not source.execute("SELECT 1 FROM accounts WHERE role='Administrator' AND active=1 LIMIT 1").fetchone():
            raise ValueError('Source has no active administrator; restore needs manual review.')
        if not apply:
            return counts
        with db.connect() as target:
            db.create_schema(target)
            if db.has_data(target):
                raise ValueError('Target FTV schema is not empty. Refusing to overwrite or merge data.')
            for table, columns in COLUMNS.items():
                if table not in tables:
                    continue
                names = ','.join(columns.split())
                placeholders = ','.join(['%s'] * len(columns.split()))
                for row in source.execute('SELECT ' + names + ' FROM ' + table):
                    target.execute('INSERT INTO ' + table + '(' + names + ') VALUES (' + placeholders + ')', row)
                actual = target.execute('SELECT count(*) AS n FROM ' + table).fetchone()['n']
                if actual != counts[table]:
                    raise ValueError('Migration count mismatch: ' + table)
            for table in ('accounts', 'messages'):
                target.execute("SELECT setval(pg_get_serial_sequence(%s,'id'), COALESCE(MAX(id),1), MAX(id) IS NOT NULL) FROM " + table, ('ftv.' + table,))
            # The connection context commits only if every table succeeds.
            # Old login sessions are intentionally not imported: users sign in again.
        return counts


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('sqlite_backup', help='Path to a consistent SQLite backup')
    parser.add_argument('--apply', action='store_true', help='Write to an empty PostgreSQL target; default only validates and counts the source')
    args = parser.parse_args()
    try:
        result = migrate(args.sqlite_backup, args.apply)
    except db.DB_ERRORS as exc:
        raise SystemExit('PostgreSQL migration failed; transaction rolled back. Error type: ' + type(exc).__name__) from None
    except (OSError, ValueError, sqlite3.Error) as exc:
        raise SystemExit('Migration stopped: ' + str(exc)) from None
    print('Migration committed.' if args.apply else 'Read-only source validation; no target writes.')
    for table, count in result.items():
        print(f'{table}: {count}')
    print('Sessions are not copied. Keep the SQLite backup.')
