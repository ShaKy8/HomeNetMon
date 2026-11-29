from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import json
from pathlib import Path
import sqlite3

import pytest

from scripts.backup_database import BackupManager


@pytest.mark.parametrize('recipient_config', [{}, {'gpg_key': ''}, {'gpg_key': '   '}])
def test_encryption_without_recipient_fails_before_creating_backup(tmp_path, monkeypatch, recipient_config):
    monkeypatch.setattr(BackupManager, '_load_database_config', lambda self: None)
    manager = BackupManager({'backup_dir': tmp_path, 'encrypt': True, **recipient_config})

    def unexpected_backup():
        pytest.fail('created a plaintext backup without a GPG recipient')

    monkeypatch.setattr(manager, 'create_full_backup', unexpected_backup)
    with pytest.raises(ValueError, match='GPG recipient'):
        manager.create_backup()


def test_full_and_legacy_jobs_keep_separate_snapshots_and_metadata(tmp_path, monkeypatch):
    source = tmp_path / 'source.db'
    with closing(sqlite3.connect(source)) as connection:
        connection.execute('CREATE TABLE devices (name TEXT)')
        connection.execute("INSERT INTO devices VALUES ('router')")
        connection.commit()

    def load_database_config(manager):
        manager.db_type = 'sqlite'
        manager.sqlite_path = str(source)

    monkeypatch.setattr(BackupManager, '_load_database_config', load_database_config)
    backup_dir = tmp_path / 'backups'
    with ThreadPoolExecutor(max_workers=2) as executor:
        jobs = [
            executor.submit(BackupManager({'backup_dir': backup_dir}).create_backup, backup_type)
            for backup_type in ('full', 'incremental')
        ]
        backups = [job.result() for job in jobs]

    assert len({backup['filename'] for backup in backups}) == 2
    for backup in backups:
        assert backup['type'] == 'full'
        assert Path(backup['path']).is_file()
        with closing(sqlite3.connect(backup['path'])) as connection:
            assert connection.execute('SELECT name FROM devices').fetchall() == [('router',)]

    metadata = json.loads((backup_dir / 'backup_metadata.json').read_text())
    assert {entry['filename'] for entry in metadata} == {backup['filename'] for backup in backups}


def test_legacy_postgres_backup_uses_full_dump(tmp_path, monkeypatch):
    monkeypatch.setattr(BackupManager, '_load_database_config', lambda self: None)
    manager = BackupManager({'backup_dir': tmp_path})
    manager.db_type = 'postgresql'
    full_dump = {'type': 'full', 'filename': 'full.sql'}
    monkeypatch.setattr(manager, '_backup_postgresql_full', lambda timestamp: full_dump)

    assert manager.create_backup('incremental') == full_dump
