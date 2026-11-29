from datetime import datetime, timedelta

from sqlalchemy.exc import SQLAlchemyError

from models import Configuration, DiscoveryRun
from services.discovery_history import recent_discovery, record_run
from services.retention import RETENTION_TABLES, purge_table


def save_run(scan_id, duration, *, status='completed', network='192.168.1.0/24', age_days=0):
    snapshot = {
        'scan_id': scan_id,
        'status': status,
        'finished_at': (datetime.utcnow() - timedelta(days=age_days)).isoformat() + 'Z',
        'duration_seconds': duration,
    }
    record_run(snapshot, network)
    return snapshot


def test_typical_duration_requires_three_successes_in_the_same_network(db_session):
    Configuration.set_value('network_range', '192.168.1.0/24')
    save_run(1, 300, status='partial')
    save_run(2, 400, network='192.168.2.0/24')
    save_run(3, 1200)
    save_run(4, 1300)
    assert recent_discovery()['typical_duration'] is None

    last_success = save_run(5, 1250, network='192.168.1.42/24')
    latest = save_run(6, 100, status='failed')
    history = recent_discovery()
    assert history['recent_runs'][0] == latest
    assert len(history['recent_runs']) == 5
    assert history['last_success'] == last_success
    assert history['typical_duration'] == {'min_seconds': 1200, 'max_seconds': 1300, 'sample_count': 3}


def test_timing_uses_only_the_ten_most_recent_successes(db_session):
    Configuration.set_value('network_range', '192.168.1.0/24')
    for i in range(1, 13):
        save_run(i, 100 * i)
    assert recent_discovery()['typical_duration'] == {'min_seconds': 300, 'max_seconds': 1200, 'sample_count': 10}


def test_retention_preserves_latest_success_even_if_it_is_old(db_session):
    save_run(1, 1000, age_days=200)
    last_success = save_run(2, 1100, age_days=91)
    save_run(3, 100, age_days=91, status='partial')
    newest = save_run(4, 10, status='failed')
    rule = next(rule for rule in RETENTION_TABLES if rule.table == DiscoveryRun.__tablename__)
    assert purge_table(rule) == 2
    history = recent_discovery()
    assert history['recent_runs'] == [newest, last_success]
    assert history['last_success'] == last_success


def test_history_write_failure_keeps_the_completed_scan_available(app, db_session, monkeypatch):
    def unavailable(*args):
        raise SQLAlchemyError('history unavailable')

    scanner = app._scanner
    monkeypatch.setattr(scanner, '_scan_network', lambda: 0)
    monkeypatch.setattr('monitoring.scanner.record_run', unavailable)
    scanner.scan_network()

    assert scanner.scan_status()['status'] == 'completed'
    assert scanner.is_scanning is False
    assert DiscoveryRun.query.count() == 0
