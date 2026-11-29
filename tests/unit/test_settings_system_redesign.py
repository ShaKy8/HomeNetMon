from models import Configuration


def _headers(client):
    return {'X-CSRF-Token': client.get('/api/csrf-token').get_json()['csrf_token']}


def test_partial_monitoring_save_reports_the_field_and_what_persisted(client, db_session):
    result = client.put('/api/config/network', json={'ping_interval': 600, 'scan_interval': 10},
                        headers=_headers(client))
    assert result.status_code == 400
    assert result.get_json()['field'] == 'scan_interval'
    assert result.get_json()['updated_fields'] == ['ping_interval']
    assert Configuration.get_value('ping_interval') == '600'


def test_partial_notification_save_reports_the_field_and_what_persisted(client, db_session):
    result = client.put('/api/config/alerts', json={'email_enabled': True, 'high_latency_threshold': 1},
                        headers=_headers(client))
    assert result.status_code == 400
    assert result.get_json()['field'] == 'high_latency_threshold'
    assert result.get_json()['updated_fields'] == ['email_enabled']
    assert Configuration.get_value('alert_email_enabled') == 'true'


def test_settings_exposes_saved_and_draft_channel_tests_and_discard_controls(client):
    page = client.get('/settings').get_data(as_text=True)
    assert 'Service Running' not in page
    for label in ('Monitoring', 'Notifications', 'Appearance', 'Maintenance'):
        assert label in page
    for action in ('Test saved push settings', 'Test saved email settings', 'Test entered webhook URL',
                   'Test entered Discord URL'):
        assert action in page
    assert 'id="network-discard"' in page and 'id="alerts-discard"' in page
    assert 'confirm: true' in page and 'CLEAR PING HISTORY' in page


def test_system_links_to_maintenance_and_exposes_real_status_panels(client):
    page = client.get('/about').get_data(as_text=True)
    assert 'href="/settings#system"' in page
    for panel in ('thread-health-summary', 'watchdog-health', 'retention-health', 'tailscale-summary', 'build-info'):
        assert f'id="{panel}"' in page
    assert 'No background service checks reported.' in page
    assert client.get('/api/system/health').get_json()['watchdog_stale_after_s'] > 0
