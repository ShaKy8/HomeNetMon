#!/usr/bin/env python3
"""Plan or add the device availability columns to an existing SQLite database.

Take a fresh online backup and stop HomeNetMon before applying with --execute.
Use --db to rehearse on a copy. Startup also adds the same columns idempotently.
"""

import argparse
import sqlite3
import sys
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(PROJECT_ROOT))

from models import DEVICE_AVAILABILITY_COLUMNS


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--db', type=Path, default=PROJECT_ROOT / 'production_data' / 'homeNetMon.db')
    parser.add_argument('--execute', action='store_true', help='Apply the changes instead of previewing them')
    args = parser.parse_args()

    mode = 'rw' if args.execute else 'ro'
    uri = f'{args.db.resolve().as_uri()}?mode={mode}'
    with sqlite3.connect(uri, uri=True) as conn:
        if args.execute:
            conn.execute('BEGIN IMMEDIATE')
        columns = {row[1] for row in conn.execute('PRAGMA table_info(devices)')}
        if not columns:
            raise SystemExit('This database has no devices table.')
        if conn.execute('PRAGMA quick_check').fetchone()[0] != 'ok':
            raise SystemExit('SQLite quick_check failed.')
        pending = {name: ddl for name, ddl in DEVICE_AVAILABILITY_COLUMNS.items() if name not in columns}
        if args.execute:
            for name, ddl in pending.items():
                conn.execute(f'ALTER TABLE devices ADD COLUMN {name} {ddl}')
    if pending:
        print(f"{'Added' if args.execute else 'Would add'} {', '.join(pending)}.")
    else:
        print('All device availability columns are present.')


if __name__ == '__main__':
    main()
