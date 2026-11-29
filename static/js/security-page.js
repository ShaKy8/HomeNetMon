(() => {
    'use strict';

    const byId = (id) => document.getElementById(id);
    const securityWindow = () => byId('security-window').value;
    const scanLabels = {
        running: 'Security scan in progress',
        stopping: 'Stopping after the current device',
        saving: 'Saving observations',
        completed: 'Latest sweep finished',
        stopped: 'Sweep stopped',
        failed: 'Sweep failed',
    };
    const severityLabels = { critical: 'Critical', high: 'High', medium: 'Medium', warning: 'Warning', low: 'Low', info: 'Info' };
    const typeLabels = {
        new_service: 'New service',
        open_port: 'New open port',
        suspicious_port: 'Port flagged for review',
        vulnerability: 'High-risk service',
    };
    const typeLabel = (value) => typeLabels[value] || String(value).replaceAll('_', ' ');
    const dateLabel = (value) => value ? new Date(value).toLocaleString() : 'No recorded scan';
    const settings = {
        'scan-interval': 'security_scan_interval_hours',
        'top-ports': 'security_top_ports',
        'service-detection': 'security_service_detection',
        'version-detection': 'security_version_detection',
    };
    const savedSettings = {};
    let dataRequest = 0;
    let scanTimer;
    let scanRequest;
    let scanAction = false;
    let scanProgress;

    document.addEventListener('DOMContentLoaded', () => {
        const selectedHours = new URLSearchParams(location.search).get('hours');
        if (['24', '72', '168', '720'].includes(selectedHours)) byId('security-window').value = selectedHours;
        byId('security-window').addEventListener('change', () => {
            const url = new URL(location.href);
            url.searchParams.set('hours', securityWindow());
            history.replaceState(null, '', url);
            loadData();
        });
        byId('security-finding-status').addEventListener('change', loadData);
        byId('refresh-security-data').addEventListener('click', () => {
            loadData();
            checkScan();
        });
        byId('run-security-scan').addEventListener('click', () => changeScan('run-scan'));
        byId('stop-security-scan').addEventListener('click', () => changeScan('stop-scan'));
        byId('security-alerts-table').addEventListener('click', acknowledgeFinding);
        byId('acknowledge-all-alerts').addEventListener('click', acknowledgeAll);
        byId('network-overview-table').addEventListener('click', scanDevice);
        byId('security-settings-form').addEventListener('submit', saveSettings);

        loadData();
        checkScan();
        loadSettings();
        setInterval(() => { if (!document.hidden) loadData(); }, 60000);
        document.addEventListener('visibilitychange', () => { if (!document.hidden) checkScan(); });
    });

    async function loadData() {
        const request = ++dataRequest;
        const hours = securityWindow();
        const status = byId('security-finding-status').value;
        try {
            const [coverage, findings] = await Promise.all([
                apiRequest(`/api/security/network-overview?hours=${hours}`),
                apiRequest(`/api/security/alerts?hours=${hours}&status=${status}&limit=50`),
            ]);
            if (request !== dataRequest) return;
            renderCoverage(coverage.network_overview);
            renderFindings(findings.alerts);
            byId('security-data-status').textContent = '';
        } catch {
            if (request === dataRequest) {
                byId('security-data-status').textContent = 'Security data could not be refreshed. Showing any previously loaded observations.';
                if (byId('devices-scanned').textContent === '—') {
                    byId('security-coverage-note').textContent = 'Scan history unavailable.';
                    byId('security-alerts-table').textContent = 'Findings unavailable.';
                    byId('network-overview-table').textContent = 'Device observations unavailable.';
                }
            }
        }
    }

    function renderCoverage(data) {
        const lastScan = data.last_completed_at ? `Last recorded device scan ${dateLabel(data.last_completed_at)}.` :
            'No completed device scans recorded.';
        byId('security-coverage-note').textContent = `${lastScan} Coverage is measured against monitored devices in range.`;
        byId('devices-scanned').textContent = `${data.scanned_devices} / ${data.total_devices}`;
        byId('total-open-ports').textContent = data.scanned_devices ? data.total_open_ports : '—';
        byId('security-open-findings').textContent = data.open_findings;
        byId('high-risk-devices').textContent = data.high_risk_devices;
        const output = byId('network-overview-table');
        if (!data.devices.length) {
            output.textContent = 'No monitored devices in range.';
        } else {
            output.innerHTML = `<div class="table-responsive" tabindex="0" role="region" aria-label="Device observations">
                <table class="table mb-0">
                    <thead><tr><th scope="col">Device</th><th scope="col">Latest completed scan</th>
                    <th scope="col">Open ports</th><th scope="col">Services</th><th scope="col">Actions</th></tr></thead>
                    <tbody>${data.devices.map(device => `<tr>
                        <th scope="row"><a href="/device/${Number(device.id)}">${escapeHtml(device.name)}</a>
                            <small class="d-block security-muted">${escapeHtml(device.ip_address)}</small></th>
                        <td>${escapeHtml(dateLabel(device.last_scanned_at))}
                            ${device.coverage === 'older' ? '<small class="d-block security-muted">Outside selected range</small>' : ''}
                            ${device.baseline === true ? '<small class="d-block security-muted">Baseline observation</small>' : ''}
                            ${device.baseline === false ? '<small class="d-block security-muted">Compared with prior scan</small>' : ''}</td>
                        <td>${device.latest_open_ports ?? '—'}</td>
                        <td>${device.services.length ? device.services.map(escapeHtml).join(', ') : '—'}</td>
                        <td><button class="btn-modern" type="button" data-security-device="${Number(device.id)}"
                            aria-label="Scan ${escapeHtml(device.name)}">Scan device</button></td>
                    </tr>`).join('')}</tbody>
                </table></div>`;
        }
        renderBreakdown('security-breakdown-severity', data.findings_by_severity, (severity) => severityLabels[severity] || severity);
        renderBreakdown('security-breakdown-type', data.findings_by_type, typeLabel);
    }

    function renderBreakdown(id, values, labelFor) {
        const counts = Object.entries(values || {}).sort((a, b) => b[1] - a[1]);
        const total = counts.reduce((sum, [, count]) => sum + count, 0);
        byId(id).innerHTML = total
            ? counts.map(([label, count]) => `<div><span>${escapeHtml(labelFor(label))}</span>
                <meter aria-hidden="true" min="0" max="${total}" value="${count}"></meter><strong>${count}</strong></div>`).join('')
            : 'No unresolved findings in this range.';
    }

    function renderFindings(alerts) {
        const output = byId('security-alerts-table');
        if (!alerts.length) {
            output.textContent = 'No matching findings in this time range.';
            return;
        }
        output.innerHTML = `<ul class="security-result-list">${alerts.map(alert => `<li>
            <div class="security-finding-meta">
                <strong>${escapeHtml(typeLabel(alert.alert_type))}</strong>
                <span class="${['critical', 'high'].includes(alert.severity) ? 'security-finding-priority' : 'security-muted'}">${escapeHtml(severityLabels[alert.severity] || alert.severity)}</span>
                <span class="security-muted">${escapeHtml(dateLabel(alert.created_at))}</span>
            </div>
            <p class="my-1">${escapeHtml(alert.message.replace('[SECURITY] ', ''))}</p>
            <div class="d-flex flex-wrap gap-2 align-items-center">
                <a href="/device/${Number(alert.device_id)}">${escapeHtml(alert.device_name)}</a>
                <a href="/alerts?alert_id=${Number(alert.id)}&amp;alert_type_prefix=security_">View alert</a>
                ${alert.resolved ? '<span class="security-muted">Resolved</span>' : alert.acknowledged
                    ? '<span class="security-muted">Acknowledged</span>'
                    : `<button class="btn-modern" type="button" data-acknowledge-security="${Number(alert.id)}">Acknowledge</button>`}
            </div>
        </li>`).join('')}</ul>`;
    }

    function renderScan(progress) {
        const panel = byId('scan-progress-container');
        const previousActive = scanProgress?.active;
        scanProgress = progress;
        panel.hidden = progress.status === 'idle';
        setScanActions();
        const bar = byId('scan-progress-bar');
        bar.hidden = !progress.active || progress.total_devices === 0;
        if (!bar.hidden) {
            bar.max = progress.total_devices;
            bar.value = progress.devices_completed;
        }
        const label = scanLabels[progress.status] || '';
        if (byId('scan-status-text').textContent !== label) byId('scan-status-text').textContent = label;
        const counts = `${progress.devices_scanned} scanned · ${progress.devices_skipped} skipped · ${progress.devices_failed} failed`;
        const excluded = progress.devices_excluded ? ` · ${progress.devices_excluded} excluded` : '';
        const duration = progress.duration_formatted ? ` · ${progress.duration_formatted}` : '';
        const device = progress.active && progress.current_device ? ` · Checking ${progress.current_device}` : '';
        byId('scan-details').textContent = progress.error_message || counts + excluded + duration + device;
        if (previousActive && !progress.active) loadData();
    }

    function setScanActions() {
        byId('run-security-scan').disabled = scanAction || !scanProgress || scanProgress.active;
        byId('stop-security-scan').hidden = !scanProgress?.active;
        byId('stop-security-scan').disabled = scanAction || scanProgress?.status !== 'running';
    }

    function checkScan() {
        clearTimeout(scanTimer);
        scanRequest ??= apiRequest('/api/security/scan-progress')
            .then(result => renderScan(result.progress))
            .catch(() => {
                byId('scan-progress-container').hidden = false;
                byId('scan-status-text').textContent = 'Scan status unavailable';
            })
            .finally(() => {
                scanRequest = null;
                scanTimer = setTimeout(checkScan, scanProgress?.active ? 5000 : 30000);
            });
        return scanRequest;
    }

    async function changeScan(action) {
        scanAction = true;
        setScanActions();
        try {
            await apiRequest(`/api/security/${action}`, { method: 'POST' });
        } catch (error) {
            showError(error.message);
        } finally {
            await checkScan();
            scanAction = false;
            setScanActions();
        }
    }

    async function scanDevice(event) {
        const button = event.target.closest('[data-security-device]');
        if (!button) return;
        button.disabled = true;
        button.textContent = 'Scanning…';
        try {
            const result = await apiRequest(`/api/security/device/${button.dataset.securityDevice}/scan`, { method: 'POST' });
            if (!result.success) throw new Error(result.error || 'Could not scan the device.');
            showSuccess(`Device scan finished. ${result.open_ports} open ports observed.`);
            await loadData();
        } catch (error) {
            showError(error.message);
        } finally {
            button.disabled = false;
            button.textContent = 'Scan device';
        }
    }

    async function acknowledgeFinding(event) {
        const button = event.target.closest('[data-acknowledge-security]');
        if (!button) return;
        button.disabled = true;
        try {
            await apiRequest(`/api/monitoring/alerts/${button.dataset.acknowledgeSecurity}/acknowledge`, { method: 'POST' });
            showSuccess('Alert acknowledged');
            await loadData();
        } catch (error) {
            showError(error.message);
        } finally {
            button.disabled = false;
        }
    }

    async function acknowledgeAll() {
        if (!confirm('Acknowledge every open security alert across all time ranges?')) return;
        try {
            await apiRequest('/api/monitoring/alerts/acknowledge-all', {
                method: 'POST', body: { alert_type_prefix: 'security_', acknowledged_by: 'security_page' },
            });
            showSuccess('Security alerts acknowledged');
            await loadData();
        } catch (error) {
            showError(error.message);
        }
    }

    function fieldValue(id) {
        const field = byId(id);
        return field.type === 'checkbox' ? String(field.checked) : field.value;
    }

    async function loadSettings() {
        try {
            const { database_config: values } = await apiRequest('/api/config');
            for (const [id, key] of Object.entries(settings)) {
                const field = byId(id);
                const value = values?.[key]?.value;
                if (value != null) {
                    if (field.type === 'checkbox') field.checked = String(value) === 'true';
                    else field.value = value;
                }
                savedSettings[id] = fieldValue(id);
            }
            byId('save-security-settings').disabled = false;
        } catch {
            byId('security-settings-status').textContent = 'Settings unavailable. Reload the page to try again.';
        }
    }

    async function saveSettings(event) {
        event.preventDefault();
        const submit = byId('save-security-settings');
        const status = byId('security-settings-status');
        submit.disabled = true;
        let saved = 0;
        try {
            for (const [id, key] of Object.entries(settings)) {
                const value = fieldValue(id);
                if (savedSettings[id] === value) continue;
                await apiRequest(`/api/config/${key}`, { method: 'PUT', body: { value } });
                savedSettings[id] = value;
                saved++;
            }
            status.textContent = saved ? 'Settings saved. They apply to the next sweep.' : 'No pending changes.';
        } catch (error) {
            status.textContent = `${saved ? saved + ' changes saved. ' : ''}${error.message}`;
        } finally {
            submit.disabled = false;
        }
    }
})();
