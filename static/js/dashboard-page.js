/**
 * Dashboard Page Controller
 * Handles device display, filtering, scanning, and real-time updates
 */

// State Management
let socket;
let devicesData = [];
const inventoryView = Boolean(document.getElementById('device-search'));
let currentView = 'table';
let matchingDevices = [];
let advancedMode = false;
let filters = {
    search: '',
    status: '',
    type: '',
    sortBy: 'name',
    group: '',
    monitoring: 'all',
    needsAttention: false // triage: unnamed or untyped devices, rendered with inline editors
};
const esc = (v) => (window.escapeHtml ? window.escapeHtml(v) : String(v == null ? '' : v));

// Page Visibility API state
let pollingInterval = null;

// Initialize on DOM ready
document.addEventListener('DOMContentLoaded', function() {
    document.getElementById('refresh-all').addEventListener('click', reloadDashboard);
    if (inventoryView) {
        setupEventListeners();
        if (localStorage.getItem('deviceView') === 'grid') switchToGridView();
        if (localStorage.getItem('advancedMode') === 'true') toggleAdvancedPanel();
    } else {
        document.getElementById('scan-network').addEventListener('click', scanNetwork);
        document.getElementById('overview-mark-checked').addEventListener('click', markOverviewChecked);
        try {
            const stored = localStorage.getItem(overviewCheckKey);
            if (isOverviewTimestamp(stored)) overviewCheckedAt = stored;
        } catch { /* Overview works when browser storage is unavailable. */ }
        checkScanStatus();
    }
    reloadDashboard();
    initializeSocket();
    startPolling();
    setupPageVisibilityHandling();
});

// Start polling interval
function startPolling() {
    if (pollingInterval) {
        clearInterval(pollingInterval);
    }
    // Fallback refresh; live changes arrive over the WebSocket room subscribed below.
    pollingInterval = setInterval(reloadDashboard, 120000);
}

// Stop polling interval
function stopPolling() {
    if (pollingInterval) {
        clearInterval(pollingInterval);
        pollingInterval = null;
    }
}

// Handle page visibility changes
function setupPageVisibilityHandling() {
    document.addEventListener('visibilitychange', function() {
        if (document.hidden) {
            stopPolling();
            clearTimeout(scanPollTimer);
        } else {
            reloadDashboard();
            if (!inventoryView) checkScanStatus();
            startPolling();
        }
    });
}

// Socket.IO initialization
function initializeSocket() {
    socket = typeof window.liveSocket === 'function' ? window.liveSocket() : null;
    if (!socket) return;

    const types = inventoryView ? ['device_status', 'monitoring_summary'] : ['monitoring_summary', 'alerts'];
    const subscribe = () => socket.emit('subscribe_to_updates', { types });
    socket.on('connect', function() {
        subscribe();
        if (!inventoryView) {
            checkScanStatus();
            if (overviewSnapshot !== undefined) loadOverview();
        }
    });
    if (socket.connected) subscribe();
    socket.on('monitoring_summary', handleMonitoringSummary);
    if (inventoryView) {
        socket.on('device_status_update', handleDeviceStatusUpdate);
        return;
    }
    socket.on('disconnect', checkScanStatus);

    const refreshScan = debounce(checkScanStatus, 150);
    for (const event of ['scan_started', 'scan_progress', 'scan_completed', 'scan_error']) {
        socket.on(event, refreshScan);
    }
    socket.on('wan_status', data => applyWan({
        status: data.status, last_check: data.last_check, check_interval: wanState?.check_interval,
        gateway: {ip: data.gateway_ip, up: data.gateway_up, rtt_ms: data.gateway_rtt_ms},
        internet: {target: data.target, up: data.internet_up, primary_up: data.primary_up, rtt_ms: data.target_rtt_ms,
            secondary: data.secondary_target ? {target: data.secondary_target, up: data.secondary_up, rtt_ms: data.secondary_rtt_ms} : null},
        active_alert_id: data.active_alert_id,
        active_alert_type: data.active_alert_type,
        service_checks: data.service_checks ?? wanState?.service_checks,
        quality: data.quality === undefined ? wanState?.quality : data.quality,
    }));
    socket.on('alert_update', debounce(() => {
        if (!document.hidden) {
            loadSummary();
            loadOverview();
        }
    }, 1000));
}

// Translate the monitor's per-ping event into a partial device record.
function handleDeviceStatusUpdate(data) {
    if (!data || data.device_id === undefined) return;
    const patch = { id: data.device_id, status: data.status, latest_response_time: data.response_time };
    if (data.response_time !== null && data.response_time !== undefined) patch.last_seen = data.timestamp;
    if (data.is_monitored !== undefined) patch.is_monitored = data.is_monitored;
    handleDeviceUpdate(patch);
}

// Event Listeners Setup
function setupEventListeners() {
    // Keep filtering snappy without rebuilding the inventory on every keystroke.
    const debouncedSearch = debounce(function(searchValue) {
        filters.search = searchValue.toLowerCase();
        filterAndDisplayDevices();
    }, 150);
    document.getElementById('device-search').addEventListener('input', function(e) {
        debouncedSearch(e.target.value);
    });

    // View Toggle
    document.getElementById('grid-view').addEventListener('click', switchToGridView);
    document.getElementById('table-view').addEventListener('click', switchToTableView);

    // Action Buttons
    document.getElementById('ping-all').addEventListener('click', pingAllDevices);
    document.getElementById('toggle-advanced').addEventListener('click', toggleAdvancedPanel);

    // Advanced Filters
    document.getElementById('status-filter').addEventListener('change', function(e) {
        filters.status = e.target.value;
        filterAndDisplayDevices();
    });

    document.getElementById('type-filter').addEventListener('change', function(e) {
        filters.type = e.target.value;
        filterAndDisplayDevices();
    });

    document.getElementById('sort-by').addEventListener('change', function(e) {
        filters.sortBy = e.target.value;
        filterAndDisplayDevices();
    });
    const groupFilter = document.getElementById('group-filter');
    if (groupFilter) {
        groupFilter.addEventListener('change', function(e) {
            filters.group = e.target.value;
            filterAndDisplayDevices();
        });
    }
    document.getElementById('monitoring-scope').addEventListener('change', event => {
        filters.monitoring = event.target.value;
        filterAndDisplayDevices();
    });
    const attentionToggle = document.getElementById('needs-attention');
    if (attentionToggle) {
        attentionToggle.addEventListener('change', function(e) {
            filters.needsAttention = e.target.checked;
            if (filters.needsAttention && currentView !== 'table') switchToTableView(); else filterAndDisplayDevices();
        });
    }
    // The navbar search navigates here with ?search=<term>
    const initialSearch = new URLSearchParams(window.location.search).get('search');
    if (initialSearch) {
        document.getElementById('device-search').value = initialSearch;
        filters.search = initialSearch.toLowerCase();
    }

    // Bulk Actions
    document.getElementById('bulk-enable').addEventListener('click', () => updateMatchingMonitoring(true));
    document.getElementById('bulk-disable').addEventListener('click', () => updateMatchingMonitoring(false));

    // Export
    document.getElementById('export-csv').addEventListener('click', exportToCSV);

    // Presets
    document.getElementById('monitor-preset-security').addEventListener('click', () => applyMonitoringPreset('security'));
    document.getElementById('monitor-preset-essential').addEventListener('click', () => applyMonitoringPreset('essential'));

    // Add device + reclassify
    document.getElementById('add-device').addEventListener('click', openAddDeviceModal);
    document.getElementById('add-device-save').addEventListener('click', submitAddDevice);
    document.getElementById('add-device-form').addEventListener('keydown', (e) => { if (e.key === 'Enter') { e.preventDefault(); submitAddDevice(); } });
    document.getElementById('reclassify-devices').addEventListener('click', reclassifyDevices);
}

function openAddDeviceModal() {
    document.getElementById('add-device-form').reset();
    document.getElementById('add-device-monitor').checked = true;
    new bootstrap.Modal(document.getElementById('addDeviceModal')).show();
    setTimeout(() => document.getElementById('add-device-ip').focus(), 300);
}

async function submitAddDevice() {
    const val = (id) => document.getElementById(id).value.trim();
    const body = { ip_address: val('add-device-ip'), is_monitored: document.getElementById('add-device-monitor').checked };
    if (!body.ip_address) { showError('IP address is required'); return; }
    if (val('add-device-mac')) body.mac_address = val('add-device-mac');
    if (val('add-device-name')) body.custom_name = val('add-device-name');
    if (val('add-device-type')) body.device_type = val('add-device-type');
    if (val('add-device-group')) body.device_group = val('add-device-group');
    if (val('add-device-tags')) body.tags = val('add-device-tags');
    if (val('add-device-notes')) body.notes = val('add-device-notes');
    const btn = document.getElementById('add-device-save');
    btn.disabled = true;
    try {
        const result = await apiRequest('/api/devices', { method: 'POST', body });
        const device = result.device || {};
        showSuccess(`Added ${device.display_name || body.ip_address} (${device.device_type || 'unknown'})`);
        bootstrap.Modal.getInstance(document.getElementById('addDeviceModal')).hide();
        await loadDevices();
    } catch (error) {
        showError(`Could not add device: ${error.message}`);
    } finally {
        btn.disabled = false;
    }
}

async function reclassifyDevices() {
    const btn = document.getElementById('reclassify-devices');
    btn.disabled = true;
    try {
        const result = await apiRequest('/api/devices/reclassify', { method: 'POST', body: {} });
        showSuccess(`${result.message} (${result.checked} checked)`);
        await loadDevices();
    } catch (error) {
        showError(`Reclassify failed: ${error.message}`);
    } finally {
        btn.disabled = false;
    }
}

function tagChips(device) {
    const tags = Array.isArray(device.tags) ? device.tags : [];
    if (!tags.length) return '';
    return `<div class="device-tags">${tags.map(t => `<span class="badge bg-secondary me-1">${esc(t)}</span>`).join('')}</div>`;
}

// Load devices from API
async function loadDevices() {
    try {
        const response = await fetch('/api/devices', {cache: 'no-cache'});

        if (!response.ok) {
            throw new Error(`HTTP error! status: ${response.status}`);
        }

        const data = await response.json();
        devicesData = data.devices || [];
        refreshGroupOptions();
        updateTriageCount();
        filterAndDisplayDevices();
        document.getElementById('loading-devices').classList.add('hidden');
    } catch (error) {
        const loading = document.getElementById('loading-devices');
        loading.textContent = 'Error loading devices: ' + error.message;
        loading.classList.add('text-danger');
    }
}

let latestSummary;
let wanState;
let serviceHistories;
let serviceHistoryRequest;
let monitorStatus;
let issueSignature;
const overviewCheckKey = 'homenetmon-overview-checked-at';
let overviewCheckedAt;
let overviewSnapshot;
let overviewRequestId = 0;

function isOverviewTimestamp(value) {
    if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z$/.test(value)) return false;
    const date = new Date(value);
    return Number.isFinite(date.getTime()) && date.toISOString().slice(0, 19) === value.slice(0, 19);
}

async function loadOverview() {
    const requestId = ++overviewRequestId;
    const query = overviewCheckedAt ? `?${new URLSearchParams({since: overviewCheckedAt})}` : '';
    let result = null;
    try {
        const response = await fetch(`/api/monitoring/overview${query}`, {cache: 'no-store'});
        if (!response.ok) throw new Error();
        const data = await response.json();
        if (Array.isArray(data?.issues) && isOverviewTimestamp(data.as_of)) result = data;
    } catch { /* The existing health checks remain visible. */ }
    if (requestId !== overviewRequestId) return;
    overviewSnapshot = result;
    renderOverview();
    renderOverviewChanges();
}

function markOverviewChecked() {
    if (!overviewSnapshot) return;
    document.getElementById('overview-mark-checked').disabled = true;
    overviewCheckedAt = overviewSnapshot.as_of;
    const status = document.getElementById('overview-check-status');
    try {
        localStorage.setItem(overviewCheckKey, overviewCheckedAt);
        status.textContent = 'Marked checked in this browser.';
    } catch {
        status.textContent = 'Marked checked for this visit. Browser storage is unavailable.';
    }
    loadOverview();
}

async function loadSummary() {
    try {
        const response = await fetch('/api/monitoring/summary');
        if (!response.ok) throw new Error();
        applySummary(await response.json());
    } catch {
        applySummary(null);
    }
}

function applySummary(summary) {
    latestSummary = summary;
    if (summary) {
        const average = summary.avg_response_time > 0 ? ` · ${Math.round(summary.avg_response_time)} ms avg` : '';
        const inventory = document.getElementById('overview-inventory-summary');
        if (inventory && (summary.avg_response_time !== undefined || !inventory.textContent)) {
            inventory.textContent = `${summary.devices_up} online · ${summary.monitored_devices} monitored${average}`;
        }
    }
    renderOverview();
}

async function loadWan() {
    try {
        const response = await fetch('/api/monitoring/wan?hours=1');
        if (!response.ok) throw new Error();
        applyWan(await response.json());
        if (!inventoryView && document.querySelector('#overview-services details[open]')) await loadServiceHistories();
    } catch {
        applyWan(null);
    }
}

function serviceHistoryKey({id, kind, target}) {
    return JSON.stringify([id, kind, target]);
}

function loadServiceHistories() {
    if (!serviceHistoryRequest) {
        serviceHistoryRequest = apiRequest('/api/monitoring/service-checks')
            .then(({monitors}) => { serviceHistories = new Map(monitors.map(m => [serviceHistoryKey(m), m.history])); })
            .catch(() => { serviceHistories = null; })
            .finally(() => {
                serviceHistoryRequest = null;
                renderOverview();
            });
    }
    return serviceHistoryRequest;
}

function applyWan(data) {
    wanState = data;
    renderOverview();
}

async function loadMonitorHealth() {
    try {
        const response = await fetch('/api/system/health');
        const data = await response.json();
        if (![200, 503].includes(response.status) || !data.threads) throw new Error();
        monitorStatus = { healthy: response.ok, checkedAt: new Date().toISOString() };
    } catch {
        monitorStatus = null;
    }
    renderOverview();
}

function checkedTime(value) {
    if (!value) return '';
    const time = new Date(value);
    return Number.isNaN(time.getTime()) ? '' : time.toLocaleTimeString([], {hour: 'numeric', minute: '2-digit'});
}

function localDateTime(value) {
    const timestamp = Date.parse(value);
    return Number.isFinite(timestamp) ? new Date(timestamp).toLocaleString([], {dateStyle: 'medium', timeStyle: 'short'}) : '';
}

function overviewAlertLink({alert_id, device_id, alert_type}, status, exact = true, hours) {
    const params = new URLSearchParams();
    if (exact && alert_id) params.set('alert_id', alert_id);
    if (device_id) params.set('device_id', device_id);
    if (alert_type) params.set('alert_type', alert_type);
    params.set('status', status);
    if (hours) params.set('hours', hours);
    return `/alerts?${params}`;
}

function overviewLink(label, href) {
    const link = document.createElement('a');
    link.textContent = label;
    link.href = href;
    return link;
}

function renderOverviewRows(list, entries) {
    list.replaceChildren(...entries.map(({label, detail, href, meta, urgent, actions = []}) => {
        const row = document.createElement('li');
        row.append(href ? overviewLink(label, href) : document.createTextNode(label));
        if (meta) {
            const text = document.createElement('small');
            if (urgent) text.dataset.tone = 'attention';
            else text.className = 'overview-muted';
            text.textContent = meta;
            row.append(text);
        }
        if (detail) {
            const text = document.createElement('span');
            text.className = 'overview-muted';
            text.textContent = detail;
            row.append(text);
        }
        if (actions.length) {
            const links = document.createElement('span');
            links.className = 'overview-issue-links small';
            links.append(...actions.map(([label, href]) => overviewLink(label, href)));
            row.append(links);
        }
        return row;
    }));
}

const changeLabels = {
    problems: ['problem report', 'problem reports'],
    recoveries: ['recovery', 'recoveries'],
    devices: ['device change', 'device changes'],
};

function renderOverviewChanges() {
    const groups = document.getElementById('overview-change-groups');
    const label = document.getElementById('overview-changes-window');
    const mark = document.getElementById('overview-mark-checked');
    const changes = overviewSnapshot?.changes;
    const available = changes && Object.keys(changeLabels).every(key =>
        Number.isInteger(changes[key]?.count) && Array.isArray(changes[key].items));
    groups.hidden = !available;
    mark.disabled = !available;
    if (!available) {
        label.textContent = 'Recent activity is unavailable.';
        return;
    }
    label.textContent = overviewSnapshot.capped ? `Past 30 days · Since ${localDateTime(overviewSnapshot.since)}` :
        overviewCheckedAt ? `Since ${localDateTime(overviewSnapshot.since)}` : 'Past 24 hours';
    for (const [key, [singular, plural]] of Object.entries(changeLabels)) {
        const group = changes[key];
        const count = group.count;
        document.getElementById(`overview-change-${key}-title`).textContent = `${count} ${count === 1 ? singular : plural}`;
        const rows = group.items.slice(0, 3).map(item => ({
            label: [item.title, item.device_name].filter(Boolean).join(' · '),
            detail: key === 'devices' && item.alert_type === null ? item.message : '',
            href: item.alert_id ? overviewAlertLink(item, 'all') : item.device_id ? `/device/${Number(item.device_id)}` : null,
            meta: [localDateTime(item.happened_at), item.count > 1 ? `${item.count} reports` : ''].filter(Boolean).join(' · '),
        }));
        renderOverviewRows(document.getElementById(`overview-change-${key}-items`), rows);
    }
}

function renderConnectivity(activeType, checkedAt, secondaryReply) {
    const panel = document.getElementById('overview-connectivity');
    const {gateway, internet, active_alert_id: activeAlertId, active_alert_type: activeAlertType} = wanState || {};
    panel.hidden = !checkedAt || !(activeType || secondaryReply === true || gateway?.up == null);
    if (panel.hidden) return;
    const signal = up => up === true ? 'reachable' : up === false ? 'unreachable' : 'unknown';
    const age = formatLastSeen(checkedAt);
    const external = secondaryReply === false ? 'No external replies' : `Internet ${signal(internet?.up)}`;
    document.getElementById('overview-connectivity-check').textContent =
        `Gateway ${signal(gateway?.up)} · ${external} · Checked ${age === 'Just now' ? 'just now' : age}`;
    const pair = document.getElementById('overview-connectivity-pair');
    pair.hidden = internet?.primary_up !== false;
    if (!pair.hidden) {
        const secondary = typeof secondaryReply === 'boolean'
            ? `Secondary ${internet.secondary.target} ${secondaryReply ? 'replied' : 'missed'}` : 'No secondary result';
        pair.textContent = `Primary ${internet.target} missed · ${secondary}`;
    }
    const serviceChecks = wanState.service_checks;
    const dns = (serviceChecks?.monitors || []).reduce((mostRecent, monitor) =>
        monitor.kind === 'dns' && monitor.latest?.checked_at &&
        (!mostRecent || Date.parse(monitor.latest.checked_at) > Date.parse(mostRecent.latest.checked_at)) ? monitor : mostRecent, null);
    const result = dns?.latest || serviceChecks?.checks?.dns;
    const dnsTime = localDateTime(result?.checked_at);
    document.getElementById('overview-connectivity-dns').textContent = dnsTime
        ? `Latest DNS · ${dns?.name || 'DNS lookup'} · ${result.up ? 'Resolved' : 'Failed'} · Checked ${dnsTime}`
        : 'No DNS result available.';
    const recorded = overviewSnapshot?.connectivity;
    const matching = activeType && recorded && (activeAlertId ? recorded.alert_id === activeAlertId :
        recorded.alert_type === activeType || recorded.alert_type === 'wan_down' && internet?.up === false);
    const active = matching ? recorded : activeType && activeAlertId
        ? {alert_id: activeAlertId, alert_type: activeAlertType || activeType} : null;
    const alert = document.getElementById('overview-connectivity-alert');
    const history = document.getElementById('overview-connectivity-history');
    alert.hidden = history.hidden = !active;
    if (active) {
        alert.href = overviewAlertLink(active, 'all');
        const started = localDateTime(active.started_at);
        alert.textContent = `${active.alert_type === 'gateway_down' ? 'Gateway' : 'Internet'} alert${started ? ` · Recorded at ${started}` : ''}`;
        history.href = `/analytics?${new URLSearchParams({incident: active.alert_id})}#incidents`;
    }
    const heading = document.getElementById('overview-connectivity-related-title');
    const list = document.getElementById('overview-connectivity-related');
    const related = matching && recorded.related_devices?.length;
    heading.hidden = list.hidden = !related;
    if (!related) return;
    heading.textContent = `${recorded.related_count} possible related device ${recorded.related_count === 1 ? 'alert' : 'alerts'} close in time`;
    list.replaceChildren(...recorded.related_devices.slice(0, 3).map(device => {
        const row = document.createElement('li');
        row.append(overviewLink(device.name || 'Device offline', overviewAlertLink({
            alert_id: device.alert_id, device_id: device.id, alert_type: 'device_down',
        }, 'all')));
        const time = localDateTime(device.at);
        if (time) row.append(` · ${time}`);
        return row;
    }));
}

function setSignal(id, label, tone, timeId, time) {
    const signal = document.getElementById(id);
    signal.textContent = label;
    signal.dataset.tone = tone;
    document.getElementById(timeId).textContent = time;
}

function renderConnectionQuality(wanStale, outage) {
    const quality = wanState?.quality;
    const status = document.getElementById('overview-quality-status');
    const table = document.querySelector('#overview-quality table');
    table.hidden = !quality;
    if (!quality) {
        status.textContent = wanState === undefined ? 'Waiting for connection samples…' : 'Connection quality is unavailable.';
        return null;
    }
    const evaluated = Date.parse(quality.evaluated_at);
    const stale = wanStale || (Number.isFinite(evaluated) && Date.now() - evaluated > 1000 * quality.stale_after_s);
    document.getElementById('overview-quality-recent').textContent = `Last ${quality.recent_minutes} min`;
    document.getElementById('overview-quality-baseline').textContent = `Earlier ${quality.baseline_days} days`;
    status.textContent = stale ? 'These measurements are stale.' : 'Median reply time uses successful samples.';
    const warnings = [];
    for (const [kind, name] of [['gateway', 'Gateway'], ['external', 'External']]) {
        const probe = quality[kind];
        const row = document.getElementById(`overview-quality-${kind}`);
        const qualityNote = row.querySelector('[data-quality-state]');
        const state = stale && probe?.last_sample_at ? 'stale' : probe?.state;
        const reasons = [
            probe?.reasons?.includes('latency') ? 'slower replies' : '',
            probe?.reasons?.includes('misses') ? 'more missed replies' : '',
        ].filter(Boolean).join(' and ');
        qualityNote.textContent = state === 'degraded' ? reasons || 'Below usual' : {
            insufficient: 'Not enough samples',
            unknown: probe?.target ? 'No samples yet' : 'No target available',
            stale: 'Samples are stale',
            unreachable: 'Probe unreachable',
        }[state] || '';
        qualityNote.dataset.tone = state === 'degraded' && !outage ? 'attention' : '';
        if (state === 'degraded' && !outage && !stale) warnings.push(`${name} saw ${reasons || 'weaker results'}`);
        for (const period of ['recent', 'baseline']) {
            const cell = row.querySelector(`[data-quality-${period}]`);
            const stats = probe?.[period];
            const hasSamples = stats && stats.samples > 0;
            cell.querySelector('span').textContent = !hasSamples ? 'No samples' : Number.isFinite(stats.median_ms) ?
                `${stats.median_ms.toLocaleString([], {maximumFractionDigits: 1})} ms median` : 'No replies';
            cell.querySelector('small').textContent = hasSamples ? `${stats.misses} of ${stats.samples} missed` : '';
        }
    }
    return warnings.length ? {
        label: 'Connection quality below usual',
        detail: warnings.join(' · '),
        href: '#overview-quality',
        urgent: true,
    } : null;
}

function renderServiceChecks(gatewayReachable) {
    const services = wanState?.service_checks;
    const list = document.getElementById('overview-services');
    const empty = document.getElementById('overview-services-empty');
    const monitors = services ? (services.monitors ?? [
        ['dns', services.dns_name, 'DNS lookup', null],
        ['http', services.http_url, 'Web service', services.http_problem],
    ].filter(([, target]) => target).map(([kind, target, name, problem]) => ({
        id: `legacy-${kind}`, kind, target, name, problem, enabled: true, latest: services.checks?.[kind],
    }))).filter(monitor => !(monitor.legacy && !monitor.target)) : [];
    empty.hidden = monitors.length > 0;
    if (!empty.hidden) empty.textContent = !services
        ? (wanState === undefined ? 'Waiting for service checks…' : 'Service check status is unavailable.')
        : 'No service checks configured.';
    const existing = new Map(Array.from(list.children, row => [row.dataset.serviceId, row]));
    const template = document.getElementById('overview-service-template');
    const evidence = new Map();
    monitors.forEach((monitor, index) => {
        const {id, kind, target, name, latest, problem} = monitor;
        const history = serviceHistories?.get(serviceHistoryKey(monitor));
        const checked = localDateTime(latest?.checked_at);
        const stale = checked && Date.now() - Date.parse(latest.checked_at) > 3000 * (services.check_interval || 120);
        const failed = checked && latest?.up === false;
        const up = checked && latest?.up === true;
        const intermittent = monitor.status === 'degraded';
        const live = monitor.enabled !== false;
        const needsAttention = live && (problem || stale || failed || intermittent);
        const status = !live ? 'Disabled' : problem ? 'Needs configuration' : stale ? 'Check is stale' :
            intermittent ? 'Intermittent' : up ? (kind === 'dns' ? 'Resolved' : 'Responding') :
            failed ? 'Failed' : 'Waiting for first check';
        let row = existing.get(id);
        if (!row) {
            row = template.content.firstElementChild.cloneNode(true);
            row.dataset.serviceId = id;
            row.addEventListener('toggle', () => {
                if (row.open) loadServiceHistories();
            });
        }
        existing.delete(id);
        const content = field => row.querySelector(`[data-service-${field}]`);
        content('name').textContent = name;
        const state = content('state');
        state.textContent = status;
        state.dataset.tone = needsAttention ? 'attention' : live && up ? 'good' : '';
        content('target').textContent = [kind === 'dns' ? 'DNS' : 'LAN web', target].filter(Boolean).join(' · ');
        const response = milliseconds => Number.isFinite(milliseconds)
            ? (milliseconds < 1 ? '<1 ms' : `${Math.round(milliseconds)} ms`) : '';
        content('latest').textContent = [problem || latest?.detail,
            response(latest?.response_ms), checked ? `Checked ${checked}` : ''].filter(Boolean).join(' · ');
        const hours = history?.hours || 24;
        content('availability-label').textContent = `Availability · ${hours}h`;
        content('average-label').textContent = `Avg. successful response · ${hours}h`;
        const historyMessage = content('history-message');
        historyMessage.hidden = Boolean(history);
        if (!history) historyMessage.textContent = serviceHistories === undefined ? 'Loading history…' : 'History unavailable.';
        content('metrics').hidden = !history;
        content('availability').textContent = Number.isFinite(history?.availability_pct)
            ? `${history.availability_pct.toLocaleString([], {maximumFractionDigits: 1})}% · ${history.successful_checks}/${history.total_checks} checks passed`
            : 'No checks recorded';
        content('average').textContent = response(history?.avg_response_ms) || 'No successful checks';
        content('outage').textContent = localDateTime(history?.last_outage_at) || 'None recorded';
        content('recovery').textContent = localDateTime(history?.last_recovery_at) || 'None recorded';
        const events = content('events');
        events.hidden = !history?.events?.length;
        events.replaceChildren(...(history?.events || []).map(event => {
            const item = document.createElement('li');
            item.textContent = [event.transition === 'recovery' ? 'Recovered' : 'Outage',
                localDateTime(event.checked_at), event.detail].filter(Boolean).join(' · ');
            return item;
        }));
        if (list.children[index] !== row) list.insertBefore(row, list.children[index] || null);
        const reason = problem || (stale ? `Last checked ${checked}` : latest?.detail);
        const outcome = problem ? 'needs configuration' : stale ? 'is stale' : intermittent ? 'is intermittent' : 'failed';
        const issue = needsAttention ? {label: `${name} ${outcome}`,
            detail: [gatewayReachable ? 'Gateway reachable' : '', reason].filter(Boolean).join(' · '),
            href: '/settings#services'} : null;
        evidence.set(id, {name, status, issue});
    });
    existing.forEach(row => row.remove());
    return evidence;
}

function renderOverview() {
    if (inventoryView) return;
    const checked = checkedTime(wanState?.last_check);
    const wanTime = checked ? `Checked at ${checked}` : '';
    const stale = checked && Date.now() - Date.parse(wanState.last_check) > 3000 * (wanState.check_interval || 60);
    const currentType = !checked || stale ? null : wanState.gateway?.up === false ? 'gateway_down' :
        wanState.internet?.up === false ? 'wan_down' : null;
    const secondaryReply = wanState?.internet?.primary_up === false ? wanState.internet.secondary?.up : undefined;
    for (const [label, id, up] of [
        ['Internet', 'hero-internet', wanState?.internet?.up],
        ['Gateway', 'overview-gateway', wanState?.gateway?.up],
    ]) {
        const paired = label === 'Internet' && typeof secondaryReply === 'boolean';
        const value = stale ? 'Check is stale' : checked ? paired ? (secondaryReply ? 'Secondary replied' : 'Both targets missed') :
            up === true ? 'Reachable' : up === false ? 'Unreachable' : 'Status unknown' :
            wanState === undefined ? 'Checking…' : wanState === null ? 'Status unavailable' : 'No checks yet';
        setSignal(id, value, stale || (checked && up === false) ? 'attention' : checked && up === true ? 'good' : '',
            `overview-${label.toLowerCase()}-time`, wanTime);
    }
    const criticalTotal = latestSummary?.critical_devices;
    const criticalUp = latestSummary?.critical_devices_up;
    const criticalPaused = latestSummary?.critical_devices_paused || 0;
    const criticalAsOf = checkedTime(latestSummary?.timestamp);
    const criticalNotes = [criticalPaused ? `${criticalPaused} with sleep or maintenance active` : '',
        criticalAsOf ? `Reported at ${criticalAsOf}` : ''].filter(Boolean).join(' · ');
    setSignal('overview-critical', criticalTotal ? `${criticalUp} of ${criticalTotal} online` :
        criticalTotal === 0 ? (criticalPaused ? 'None expected online' : 'None monitored') :
            latestSummary === undefined ? 'Checking…' : 'Status unavailable',
        criticalTotal > 0 && criticalUp === criticalTotal ? 'good' : criticalTotal > criticalUp ? 'attention' : '',
        'overview-critical-time', criticalNotes);
    const monitorTime = checkedTime(monitorStatus?.checkedAt);
    setSignal('overview-monitor', monitorStatus ? (monitorStatus.healthy ? 'Healthy' : 'Degraded') :
        monitorStatus === undefined ? 'Checking…' : 'Status unavailable',
        monitorStatus?.healthy ? 'good' : monitorStatus ? 'attention' : '',
        'overview-monitor-time', monitorTime ? `Checked at ${monitorTime}` : '');

    const groups = overviewSnapshot?.issues.slice(0, 5) || [];
    const activeAlertId = wanState?.active_alert_id;
    const critical = latestSummary?.critical_attention?.slice(0, 3) || [];
    const issues = [];
    if (stale) {
        issues.push({label: 'Internet checks are stale', detail: 'No recent result from the internet monitor.', href: '/about'});
    } else if (currentType && !groups.some(group => group.alert_type === currentType || group.alert_id === activeAlertId)) {
        const gateway = currentType === 'gateway_down';
        issues.push({label: gateway ? 'Gateway is unreachable' : 'Internet check failed',
            detail: gateway ? 'The last local gateway check failed.' : wanState.gateway?.up === true ?
                'The local gateway still responds.' : 'The external check did not respond.',
            href: activeAlertId ? overviewAlertLink({alert_id: activeAlertId, alert_type: wanState.active_alert_type || currentType}, 'all') :
                `/alerts?alert_type=${currentType}`});
    }
    if (monitorStatus && !monitorStatus.healthy) {
        issues.push({label: 'Some background checks are stale', detail: 'Review service health for the affected checks.', href: '/about'});
    }
    const qualityIssue = renderConnectionQuality(stale, !checked || currentType || activeAlertId);
    if (qualityIssue) issues.push(qualityIssue);
    const serviceChecks = renderServiceChecks(checked && !stale && wanState.gateway?.up === true);
    const serviceDefinitions = wanState?.service_checks?.monitors;
    const serviceAlertIds = new Set(groups.filter(group => group.alert_type === 'service_check_down')
        .map(group => group.alert_subtype));
    for (const [id, check] of serviceChecks) {
        if (check.issue && !serviceAlertIds.has(id)) issues.push(check.issue);
    }

    for (const group of groups) {
        const serviceAlert = group.alert_type === 'service_check_down';
        const first = localDateTime(group.first_at);
        const latest = localDateTime(group.last_at);
        const repeated = group.count > 1;
        const recurring = group.recent_count > 1;
        const actions = [];
        if (!serviceAlert && (repeated || recurring) && group.alert_id) actions.push(['Latest alert', overviewAlertLink(group, 'active')]);
        if (group.alert_type === 'device_down' && critical.some(device => device.id === group.device_id)) {
            actions.push(['Device details', `/device/${Number(group.device_id)}`]);
        }
        const connectionRecovered = checked && !stale && (group.alert_type === 'gateway_down' && wanState.gateway?.up === true ||
            group.alert_type === 'wan_down' && wanState.internet?.up === true);
        const severity = group.severity || '';
        const meta = [severity ? `${severity[0].toUpperCase()}${severity.slice(1)}` : '',
            repeated ? `${group.count} open alerts` : '',
            recurring ? `${group.recent_count} reports in 7 days` : '',
            group.acknowledged ? 'Acknowledged' : '', first && first !== latest ? `First ${first}` : '',
            latest ? `${first && first !== latest ? 'Latest' : 'Reported'} ${latest} (${formatLastSeen(group.last_at).toLowerCase()})` : '',
            connectionRecovered ? 'Latest connection check passed' : '',
        ].filter(Boolean).join(' · ');
        let label = [group.title, group.device_name].filter(Boolean).join(' · ');
        let detail = group.message;
        let href = recurring && !repeated ? overviewAlertLink(group, 'all', false, 168) :
            overviewAlertLink(group, 'active', !repeated);
        if (serviceAlert) {
            const current = serviceChecks.get(group.alert_subtype);
            const definition = serviceDefinitions?.find(check => check.id === group.alert_subtype);
            const name = current?.name || definition?.name;
            const currentStatus = current ? `Current check: ${current.status.toLowerCase()}.` :
                definition?.enabled === false ? 'This check is disabled.' :
                Array.isArray(serviceDefinitions) && group.alert_subtype ? 'This check is no longer configured.' :
                    'Current check status is unavailable.';
            label = current?.issue?.label || (name ? `${name} · recorded outage` : 'Recorded service outage');
            detail = current?.issue?.detail || [currentStatus, group.message].filter(Boolean).join(' ');
            href = overviewAlertLink(group, 'active');
        }
        issues.push({label, detail, href, meta, actions, urgent: ['critical', 'high', 'warning'].includes(severity)});
    }
    for (const device of critical) {
        if (groups.some(group => group.alert_type === 'device_down' && group.device_id === device.id)) continue;
        issues.push({label: device.name, detail: device.last_seen ? `Critical device · last seen ${formatLastSeen(device.last_seen)}` :
            'Critical device · no check received', href: `/device/${Number(device.id)}`});
    }
    if (!overviewSnapshot && latestSummary?.active_alerts) {
        const count = latestSummary.active_alerts;
        issues.push({label: `${count} unresolved ${count === 1 ? 'alert' : 'alerts'}`, detail: 'Review the alert inbox.', href: '/alerts'});
    }

    const list = document.getElementById('overview-issues');
    const signature = JSON.stringify(issues);
    if (signature !== issueSignature) {
        issueSignature = signature;
        renderOverviewRows(list, issues);
    }
    const more = document.getElementById('overview-issues-more');
    more.hidden = !(overviewSnapshot?.issue_count > groups.length);
    if (!more.hidden) more.textContent = `Showing ${groups.length} of ${overviewSnapshot.issue_count} alert groups.`;
    renderConnectivity(currentType, !stale && wanState?.last_check, secondaryReply);
    const headline = document.getElementById('overview-summary-line');
    const empty = document.getElementById('overview-issues-empty');
    empty.hidden = issues.length > 0;
    const ready = [wanState, monitorStatus, latestSummary, overviewSnapshot].every(value => value !== undefined);
    const healthy = ready && checked && !stale && monitorStatus?.healthy && wanState?.gateway?.up === true && wanState.internet?.up === true &&
        criticalTotal === criticalUp && Number.isInteger(criticalTotal);
    headline.textContent = issues.length ? 'Review the items that need attention.' :
        healthy ? 'No issues need attention.' : ready ? 'Some checks are unavailable.' : 'Checking network health…';
    empty.textContent = healthy ? 'Current checks have no problems to review.' :
        ready ? 'An unavailable check can’t confirm the current state.' : 'Waiting for health checks.';
}

// Filter and display devices
function filterAndDisplayDevices() {
    let filtered = [...devicesData];
    if (filters.monitoring === 'monitored' || filters.monitoring === 'unmonitored') {
        filtered = filtered.filter(device => device.is_monitored === (filters.monitoring === 'monitored'));
    } else if (filters.monitoring === 'older') {
        const days = Number(document.getElementById('monitoring-scope').dataset.staleDays);
        const cutoff = Date.now() - days * 86400000;
        filtered = filtered.filter(device => !device.is_monitored && device.last_seen && Date.parse(device.last_seen) < cutoff);
    }

    // Apply search filter
    if (filters.search) {
        filtered = filtered.filter(device => {
            const name = (device.display_name || device.hostname || '').toLowerCase();
            const ip = (device.ip_address || '').toLowerCase();
            const status = inventoryStatus(device);
            const tags = (Array.isArray(device.tags) ? device.tags : []).join(' ').toLowerCase();
            const notes = (device.notes || '').toLowerCase();
            return name.includes(filters.search) ||
                   ip.includes(filters.search) ||
                   status.includes(filters.search) || deviceStatusText(device, status).toLowerCase().includes(filters.search) ||
                   tags.includes(filters.search) ||
                   notes.includes(filters.search);
        });
    }

    // Apply group filter (device_group is free text set in the device editor)
    if (filters.group) {
        filtered = filtered.filter(device => (device.device_group || '') === filters.group);
    }

    // Apply status filter
    if (filters.status) {
        filtered = filtered.filter(device => inventoryStatus(device) === filters.status);
    }

    // Triage: only devices that still need a name or a type
    if (filters.needsAttention) {
        filtered = filtered.filter(needsAttention);
    }

    // Apply type filter on the classified device_type (the API also has /api/devices/types)
    if (filters.type) {
        const groups = {
            network: ['router', 'switch', 'gateway', 'access_point', 'network'],
            cameras: ['camera'],
            smart: ['smart_home', 'iot', 'speaker', 'tv', 'media', 'thermostat', 'sensor'],
            personal: ['computer', 'laptop', 'phone', 'tablet', 'apple', 'gaming'],
            printers: ['printer'],
            storage: ['storage', 'nas', 'server'],
            unknown: ['unknown', '']
        };
        const wanted = groups[filters.type] || [];
        filtered = filtered.filter(device => wanted.includes((device.device_type || 'unknown').toLowerCase()));
    }

    // Sort devices
    filtered.sort((a, b) => {
        switch(filters.sortBy) {
            case 'status':
                return inventoryStatus(a).localeCompare(inventoryStatus(b));
            case 'response':
                return (b.latest_response_time || 0) - (a.latest_response_time || 0);
            case 'lastseen':
                return new Date(b.last_seen || 0) - new Date(a.last_seen || 0);
            default: // name
                const nameA = a.display_name || a.hostname || a.ip_address;
                const nameB = b.display_name || b.hostname || b.ip_address;
                return nameA.localeCompare(nameB);
        }
    });

    // Update device count
    matchingDevices = filtered;
    document.getElementById('device-count').textContent = filtered.length;

    // Display based on current view
    if (currentView === 'grid') {
        displayGridView(filtered);
    } else {
        displayTableView(filtered);
    }

    // Show/hide no devices message
    const noDevicesElement = document.getElementById('no-devices');
    if (filtered.length === 0) {
        noDevicesElement.classList.remove('hidden');
    } else {
        noDevicesElement.classList.add('hidden');
    }
}

// A device needs attention when nobody (person or resolver) has named it, or its type is unknown
function needsAttention(device) {
    const unnamed = !device.custom_name && !device.hostname;
    const untyped = !device.device_type || device.device_type === 'unknown';
    return unnamed || untyped;
}

function updateTriageCount() {
    const badge = document.getElementById('needs-attention-count');
    if (!badge) return;
    const count = devicesData.filter(needsAttention).length;
    badge.textContent = count;
    badge.hidden = count === 0;
}

// Inline editors for the triage view: name, type, group, Save, Reclassify
function createTriageRow(device) {
    const status = inventoryStatus(device);
    const types = Array.isArray(window.DEVICE_TYPES) ? window.DEVICE_TYPES : [['unknown', 'Unknown']];
    const current = device.device_type || 'unknown';
    const options = types.map(([value, label]) =>
        `<option value="${esc(value)}"${value === current ? ' selected' : ''}>${esc(label)}</option>`).join('');
    const identity = [device.vendor, device.mac_address].filter(Boolean).join(' · ');
    return `
        <tr data-device-id="${device.id}" class="triage-row">
            <td><span class="status-dot status-${status}" aria-hidden="true"></span> <span class="device-status-label">${deviceStatusText(device, status)}</span></td>
            <td>
                <input type="text" class="form-control form-control-sm triage-name" maxlength="255"
                       value="${esc(device.custom_name || '')}" placeholder="${esc(device.hostname || device.ip_address || 'name')}">
                <div class="small text-muted mt-1">${esc(identity || 'no vendor / MAC')}</div>
            </td>
            <td style="font-family: monospace;">${esc(device.ip_address)}</td>
            <td><select class="form-select form-select-sm triage-type">${options}</select></td>
            <td><input type="text" class="form-control form-control-sm triage-group" maxlength="100"
                       value="${esc(device.device_group || '')}" placeholder="group"></td>
            <td>${formatLastSeen(device.last_seen)}</td>
            <td>
                <button class="btn btn-sm btn-success" onclick="saveTriage(${device.id}, event)" title="Save name, type and group">
                    <i class="bi bi-check-lg"></i>
                </button>
                <button class="btn btn-sm btn-outline-light" onclick="reclassifyOne(${device.id}, event)" title="Re-run type detection for this device">
                    <i class="bi bi-tags"></i>
                </button>
                <button class="btn btn-sm btn-outline-light" onclick="openDeviceDetails(${device.id})" title="Open device page">
                    <i class="bi bi-eye"></i>
                </button>
            </td>
        </tr>
    `;
}

async function saveTriage(deviceId, ev) {
    if (ev && typeof ev.stopPropagation === 'function') ev.stopPropagation();
    const row = document.querySelector(`tr.triage-row[data-device-id="${deviceId}"]`);
    if (!row) return;
    const body = {
        custom_name: row.querySelector('.triage-name').value.trim(),
        device_type: row.querySelector('.triage-type').value,
        device_group: row.querySelector('.triage-group').value.trim()
    };
    try {
        await apiRequest(`/api/devices/${deviceId}`, { method: 'PUT', body });
        showSuccess('Device updated');
        await loadDevices();
    } catch (error) {
        showError(`Could not save: ${error.message}`);
    }
}

async function reclassifyOne(deviceId, ev) {
    if (ev && typeof ev.stopPropagation === 'function') ev.stopPropagation();
    try {
        const result = await apiRequest('/api/devices/reclassify', { method: 'POST', body: { device_ids: [deviceId] } });
        if (result.changed) showSuccess(`Now typed ${result.changes[0].new}`); else showToast('No better guess for this device', 'info');
        await loadDevices();
    } catch (error) {
        showError(`Reclassify failed: ${error.message}`);
    }
}

// Keep the group <select> in sync with the groups that exist
function refreshGroupOptions() {
    const select = document.getElementById('group-filter');
    if (!select) return;
    const groups = [...new Set(devicesData.map(d => d.device_group).filter(Boolean))].sort((a, b) => a.localeCompare(b));
    const current = select.value;
    select.innerHTML = '<option value="">All groups</option>' +
        groups.map(g => `<option value="${esc(g)}">${esc(g)}</option>`).join('');
    if (groups.includes(current)) select.value = current; else filters.group = '';
}

function groupBadge(device) {
    const bits = [device.device_group, device.room_location].filter(Boolean);
    return bits.length ? `<span class="badge bg-secondary ms-1" title="Group / room">${esc(bits.join(' · '))}</span>` : '';
}

// Display devices in grid view
function displayGridView(devices) {
    const container = document.getElementById('devices-grid-view');
    container.innerHTML = devices.map(device => createDeviceCard(device)).join('');
}

// Create device card HTML
const deviceStatusLabels = {up: 'Online', down: 'Offline', warning: 'Warning', unknown: 'Unknown', unmonitored: 'Not monitored'};

function deviceStatusText(device, status) {
    const expectation = {maintenance: 'Maintenance', may_sleep: 'May sleep'}[device.availability_expectation];
    return device.is_monitored && expectation ? `${deviceStatusLabels[status]} · ${expectation}` : deviceStatusLabels[status];
}

function inventoryStatus(device) {
    if (!device.is_monitored) return 'unmonitored';
    return Object.hasOwn(deviceStatusLabels, device.status) ? device.status : 'unknown';
}

function createDeviceCard(device) {
    const statusClass = inventoryStatus(device);
    const name = device.display_name || device.hostname || 'Unknown Device';
    const lastSeen = formatLastSeen(device.last_seen);
    const responseTime = device.latest_response_time
        ? `${Math.round(device.latest_response_time)}ms`
        : '--';

    return `
        <a class="device-card" data-device-id="${device.id}" href="/device/${Number(device.id)}">
            <div class="device-name">
                <span class="status-dot status-${statusClass}"></span>
                ${esc(name)}${groupBadge(device)}
            </div>
            <div class="device-ip">${esc(device.ip_address)}</div>
            <span class="device-status-label">${deviceStatusText(device, statusClass)}</span>
            ${tagChips(device)}
            <div class="device-stats">
                <span><i class="bi bi-lightning"></i> ${responseTime}</span>
                <span><i class="bi bi-clock"></i> ${lastSeen}</span>
            </div>
        </a>
    `;
}

// Display devices in table view
function displayTableView(devices) {
    const tbody = document.getElementById('devices-table-body');
    const head = document.getElementById('devices-table-head');
    if (head) {
        head.innerHTML = filters.needsAttention
            ? '<tr><th>Status</th><th>Name</th><th>IP Address</th><th>Type</th><th>Group</th><th>Last Seen</th><th>Actions</th></tr>'
            : '<tr><th>Status</th><th>Name</th><th>IP Address</th><th>Response Time</th><th>Last Seen</th><th>Monitoring</th><th>Actions</th></tr>';
    }
    tbody.innerHTML = devices.map(device => filters.needsAttention ? createTriageRow(device) : createDeviceRow(device)).join('');
}

// Create device table row HTML
function createDeviceRow(device) {
    const statusClass = inventoryStatus(device);
    const name = device.display_name || device.hostname || 'Unknown Device';
    const lastSeen = formatLastSeen(device.last_seen);
    const responseTime = device.latest_response_time
        ? `${Math.round(device.latest_response_time)}ms`
        : '--';
    const monitoringStatus = device.is_monitored ? 'Enabled' : 'Disabled';

    return `
        <tr data-device-id="${device.id}">
            <td><span class="status-dot status-${statusClass}" aria-hidden="true"></span> <span class="device-status-label">${deviceStatusText(device, statusClass)}</span></td>
            <td><a href="/device/${Number(device.id)}">${esc(name)}</a>${groupBadge(device)}</td>
            <td style="font-family: monospace;">${esc(device.ip_address)}</td>
            <td>${responseTime}</td>
            <td>${lastSeen}</td>
            <td>
                <span class="badge ${device.is_monitored ? 'bg-success' : 'bg-secondary'}">
                    ${monitoringStatus}
                </span>
            </td>
            <td>
                <button class="btn btn-sm btn-outline-secondary" onclick="toggleMonitoring(${device.id}, event)" aria-label="${device.is_monitored ? 'Stop monitoring' : 'Start monitoring'}">
                    <i class="bi bi-power"></i>
                </button>
                <button class="btn btn-sm btn-outline-secondary" onclick="toggleAlertOnDown(${device.id}, event)" aria-label="${device.alerts_on_down ? 'Alerts when down (click to silence)' : 'No down alert (click to enable)'}">
                    <i class="bi ${device.alerts_on_down ? 'bi-bell' : 'bi-bell-slash'}"></i>
                </button>
            </td>
        </tr>
    `;
}

// Format last seen timestamp
function formatLastSeen(timestamp) {
    if (!timestamp) return 'Never';
    const date = new Date(timestamp);
    const now = new Date();
    const diffMs = now - date;
    const diffMins = Math.floor(diffMs / 60000);

    if (diffMins < 1) return 'Just now';
    if (diffMins < 60) return `${diffMins}m ago`;
    if (diffMins < 1440) return `${Math.floor(diffMins / 60)}h ago`;
    return `${Math.floor(diffMins / 1440)}d ago`;
}

// View switching functions
function switchToGridView() {
    currentView = 'grid';
    document.getElementById('grid-view').classList.add('active');
    document.getElementById('grid-view').setAttribute('aria-pressed', 'true');
    document.getElementById('table-view').classList.remove('active');
    document.getElementById('table-view').setAttribute('aria-pressed', 'false');
    document.getElementById('devices-grid-view').style.display = 'grid';
    document.getElementById('devices-grid-view').classList.remove('hidden');
    document.getElementById('devices-table-view').classList.add('hidden');
    document.getElementById('view-info').textContent = 'Grid View';
    localStorage.setItem('deviceView', 'grid');
    filterAndDisplayDevices();
}

function switchToTableView() {
    currentView = 'table';
    document.getElementById('table-view').classList.add('active');
    document.getElementById('table-view').setAttribute('aria-pressed', 'true');
    document.getElementById('grid-view').classList.remove('active');
    document.getElementById('grid-view').setAttribute('aria-pressed', 'false');
    document.getElementById('devices-table-view').style.display = 'block';
    document.getElementById('devices-table-view').classList.remove('hidden');
    document.getElementById('devices-grid-view').classList.add('hidden');
    document.getElementById('view-info').textContent = 'Table View';
    localStorage.setItem('deviceView', 'table');
    filterAndDisplayDevices();
}

// Toggle advanced panel
function toggleAdvancedPanel() {
    advancedMode = !advancedMode;
    const panel = document.getElementById('advanced-panel');
    const button = document.getElementById('toggle-advanced');

    if (advancedMode) {
        panel.classList.add('show');
        button.innerHTML = '<i class="bi bi-sliders"></i> Hide Advanced';
    } else {
        panel.classList.remove('show');
        button.innerHTML = '<i class="bi bi-sliders"></i> Advanced';
    }

    localStorage.setItem('advancedMode', advancedMode);
}

// Action functions
async function reloadDashboard() {
    const button = document.getElementById('refresh-all');
    if (button.disabled) return;
    button.disabled = true;
    try {
        await Promise.allSettled(inventoryView ? [loadSummary(), loadDevices(), loadWan()] :
            [loadSummary(), loadWan(), loadMonitorHealth(), loadOverview()]);
    } finally {
        button.disabled = false;
    }
}

async function pingAllDevices() {
    const button = document.getElementById('ping-all');
    button.disabled = true;
    try {
        const response = await fetch('/api/devices/ping-all', {method: 'POST'});
        if (!response.ok) throw new Error();
        showToast('Ping requested.', 'info');
        setTimeout(reloadDashboard, 2000);
    } catch {
        showToast('Could not start pings.', 'error');
    } finally {
        button.disabled = false;
    }
}

// Discovery state is reported by the scanner. Socket events prompt a refresh;
// polling covers missed events, reloads, and browsers without a live connection.
let scanStatusRequest = null;
let scanPollTimer = null;
let scanSnapshot = null;
let scanStarting = false;
let scanStatusAvailable = false;

const discoveryResults = {
    completed: 'Discovery complete', partial: 'Partial discovery', failed: 'Discovery failed',
    interrupted: 'Discovery interrupted',
};
const discoveryPhases = {
    starting: 'Starting', neighbor_table: 'Neighbor table', sweep: 'Network sweep', merge: 'Merge results',
    process: 'Process devices', save: 'Save results', finalize: 'Finalize',
};

function formatScanDuration(value) {
    if (!Number.isFinite(value) || value < 0) return '';
    if (value > 0 && value < 1) return value < 0.1 ? '<0.1 sec' : `${Math.round(value * 10) / 10} sec`;
    const seconds = Math.floor(value);
    const minutes = Math.floor(seconds / 60);
    return minutes ? `${minutes} min ${seconds % 60} sec` : `${seconds} sec`;
}

function scanDuration(run, timestamp) {
    const end = run.finished_at || timestamp || run.updated_at;
    const elapsed = Math.max(0, (Date.parse(end) - Date.parse(run.started_at)) / 1000);
    const measured = run.status !== 'running' && formatScanDuration(run.duration_seconds);
    return measured || formatScanDuration(elapsed);
}

function scanFinishedAt(run) {
    return localDateTime(run.finished_at);
}

function scanRunDetails(run) {
    const hasCounts = run.status === 'completed' || run.status === 'partial';
    return [
        scanFinishedAt(run),
        hasCounts && Number.isInteger(run.devices_found) ? `${run.devices_found} found` : '',
        hasCounts && Number.isInteger(run.new_devices) ? `${run.new_devices} new` : '',
    ].filter(Boolean);
}

function renderDiscoveryHistory(body) {
    const lastSuccess = body.last_success;
    const lastSuccessRow = document.getElementById('scan-last-success');
    lastSuccessRow.hidden = !lastSuccess || lastSuccess.scan_id === scanSnapshot?.scan_id;
    if (!lastSuccessRow.hidden) {
        document.getElementById('scan-last-success-detail').textContent = scanRunDetails(lastSuccess).join(' · ');
    }

    const range = document.getElementById('scan-duration-range');
    const measured = body.typical_duration;
    const min = formatScanDuration(measured?.min_seconds);
    const max = formatScanDuration(measured?.max_seconds);
    const samples = measured?.sample_count;
    const hasRange = min && max && Number.isInteger(samples) && samples > 0;
    range.hidden = !hasRange && measured !== null;
    range.textContent = hasRange ? `Recorded duration range · ${min} to ${max} from ${samples} successful ${samples === 1 ? 'run' : 'runs'}` :
        'More successful runs are needed to show a duration range.';

    const runs = Array.isArray(body.recent_runs) ? body.recent_runs : null;
    const rows = document.getElementById('scan-history-runs');
    const empty = document.getElementById('scan-history-empty');
    const recentRuns = (runs || []).filter(run => Object.hasOwn(discoveryResults, run?.status));
    empty.hidden = recentRuns.length > 0;
    empty.textContent = runs ? 'No discovery runs recorded yet.' : 'Discovery history is unavailable.';
    rows.hidden = !recentRuns.length;
    rows.replaceChildren(...recentRuns.map(run => {
        const item = document.createElement('li');
        const status = document.createElement('strong');
        status.textContent = discoveryResults[run.status];
        if (run.status !== 'completed') status.dataset.tone = 'attention';
        const detail = [...scanRunDetails(run), scanDuration(run)].filter(Boolean);
        item.append(status);
        if (detail.length) item.append(` · ${detail.join(' · ')}`);
        return item;
    }));

    const phases = document.getElementById('scan-history-phases');
    const latest = recentRuns[0]?.phase_seconds;
    const timings = Object.entries(discoveryPhases).flatMap(([phase, label]) => {
        const duration = formatScanDuration(latest?.[phase]);
        return duration ? [`${label} ${duration}`] : [];
    });
    phases.hidden = !timings.length;
    phases.textContent = timings.length ? `Latest run phases · ${timings.join(' · ')}` : '';
}

function renderDiscovery(body) {
    const button = document.getElementById('scan-network');
    if (body) {
        scanSnapshot = body.scan || null;
        scanStatusAvailable = true;
    }
    const status = scanSnapshot?.status;
    button.disabled = scanStarting || !scanStatusAvailable || status === 'running';
    button.textContent = scanStarting ? 'Starting…' : status === 'running' ? 'Discovery running' : 'Discover devices';
    document.getElementById('scan-phase-text').textContent = scanSnapshot ? (
        status === 'running' ? scanSnapshot.phase_label :
            discoveryResults[status] || 'Discovery status unavailable'
    ) : scanStatusAvailable ? 'No discovery running' : 'Discovery status unavailable';

    const duration = scanSnapshot && scanDuration(scanSnapshot, body?.timestamp);
    document.getElementById('scan-duration').textContent = duration ?
        `${status === 'running' ? 'Elapsed' : 'Duration'} · ${duration}` : '';
    const lastUpdate = checkedTime(scanSnapshot?.updated_at);
    const finishedAt = status === 'completed' && scanFinishedAt(scanSnapshot);
    const processing = status === 'running' && scanSnapshot.phase === 'process' && scanSnapshot.devices_found > 0 &&
        Number.isInteger(scanSnapshot.devices_processed);
    const detail = finishedAt ? `Finished ${finishedAt}` : processing ?
        `${scanSnapshot.devices_processed} of ${scanSnapshot.devices_found} devices processed` :
        lastUpdate ? `Last phase update at ${lastUpdate}` : '';
    document.getElementById('scan-status').textContent = !scanStatusAvailable ?
        'Unable to check for updates. Any result shown is the last known state.' : scanSnapshot?.message || detail;
    const showCounts = status === 'completed' || status === 'partial';
    document.getElementById('scan-results').hidden = !showCounts;
    if (showCounts) {
        document.getElementById('devices-found').textContent = scanSnapshot.devices_found;
        document.getElementById('new-devices').textContent = scanSnapshot.new_devices;
    }
    if (body) renderDiscoveryHistory(body);
}

function checkScanStatus() {
    clearTimeout(scanPollTimer);
    if (scanStatusRequest) return scanStatusRequest;
    scanStatusRequest = (async () => {
        try {
            const response = await fetch('/api/devices/scan-status', {cache: 'no-store'});
            if (!response.ok) throw new Error();
            const body = await response.json();
            const previous = scanSnapshot;
            renderDiscovery(body);
            if (scanSnapshot && (!previous || previous.scan_id !== scanSnapshot.scan_id ||
                previous.status !== scanSnapshot.status || previous.phase !== scanSnapshot.phase)) {
                const text = document.getElementById('scan-phase-text').textContent;
                document.getElementById('scan-announcement').textContent = text;
                if (previous?.scan_id === scanSnapshot.scan_id && previous.status === 'running' &&
                    ['completed', 'partial'].includes(scanSnapshot.status)) loadSummary();
            }
        } catch {
            scanStatusAvailable = false;
            renderDiscovery();
        }
    })().finally(() => {
        scanStatusRequest = null;
        if (!document.hidden) scanPollTimer = setTimeout(checkScanStatus, scanSnapshot?.status === 'running' ? 10000 : 30000);
    });
    return scanStatusRequest;
}

async function scanNetwork() {
    if (scanStarting || !scanStatusAvailable || scanSnapshot?.status === 'running') return;
    scanStarting = true;
    renderDiscovery();
    try {
        const response = await fetch('/api/devices/scan-now', {
            method: 'POST',
            headers: {'Content-Type': 'application/json'},
            body: '{}',
        });
        if (response.status === 409) {
            showToast('Discovery is already running.', 'info');
        } else if (!response.ok) {
            const body = await response.json();
            showToast(body.message || body.error || 'Could not start discovery.', 'error');
        }
    } catch {
        showToast('Could not confirm the request. Checking whether discovery started.', 'warning');
    } finally {
        // A pre-existing GET might have started before the POST was accepted.
        await scanStatusRequest;
        scanStarting = false;
        await checkScanStatus();
    }
}

// Device actions
function openDeviceDetails(deviceId) {
    window.location.href = `/device/${deviceId}`;
}

async function toggleMonitoring(deviceId, ev) {
    if (ev && typeof ev.stopPropagation === 'function') ev.stopPropagation();
    const device = devicesData.find(d => d.id === deviceId);
    if (!device) return;

    try {
        const response = await fetch(`/api/devices/${deviceId}`, {
            method: 'PUT',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ is_monitored: !device.is_monitored })
        });
        if (!response.ok) throw new Error(`HTTP ${response.status}`);
        await loadDevices();
    } catch (error) {
        showError(`Could not update monitoring: ${error.message}`);
    }
}

// Per-device "alert when down": an explicit true/false overrides the type default
async function toggleAlertOnDown(deviceId, ev) {
    if (ev && typeof ev.stopPropagation === 'function') ev.stopPropagation();
    const device = devicesData.find(d => d.id === deviceId);
    if (!device) return;
    try {
        await apiRequest(`/api/devices/${deviceId}`, { method: 'PUT', body: { alert_on_down: !device.alerts_on_down } });
        await loadDevices();
    } catch (error) {
        showError(`Could not update alerting: ${error.message}`);
    }
}

// Bulk operations: one request for all devices, one reload
async function setMonitoring(deviceIds, isMonitored) {
    if (!deviceIds.length) return true;
    try {
        const response = await fetch('/api/devices/bulk-update', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ device_ids: deviceIds, is_monitored: isMonitored })
        });
        if (!response.ok) throw new Error(`HTTP ${response.status}`);
        const result = await response.json();
        showSuccess(result.message || `${isMonitored ? 'Enabled' : 'Disabled'} monitoring for ${deviceIds.length} devices`);
        return true;
    } catch (error) {
        showError(`Bulk update failed: ${error.message}`);
        return false;
    } finally {
        await loadDevices();
    }
}

async function updateMatchingMonitoring(enabled) {
    const ids = matchingDevices.filter(device => device.is_monitored !== enabled).map(device => device.id);
    if (!ids.length) return;
    if (confirm(`${enabled ? 'Enable' : 'Disable'} monitoring for ${ids.length} ${ids.length === 1 ? 'device' : 'devices'} matching these filters?`)) {
        await setMonitoring(ids, enabled);
    }
}

// Apply monitoring preset
async function applyMonitoringPreset(preset) {
    let devicesToEnable = [];

    switch(preset) {
        case 'security':
            devicesToEnable = devicesData.filter(d => {
                const name = (d.display_name || d.hostname || '').toLowerCase();
                return name.includes('camera') || name.includes('ring') ||
                       name.includes('cam') || name.includes('security');
            });
            break;
        case 'essential':
            devicesToEnable = devicesData.filter(d => {
                const name = (d.display_name || d.hostname || '').toLowerCase();
                const gatewayIp = wanState && wanState.gateway ? wanState.gateway.ip : null;
                return name.includes('router') || name.includes('gateway') ||
                       d.device_type === 'router' || (gatewayIp && d.ip_address === gatewayIp);
            });
            break;
    }

    const keep = new Set(devicesToEnable.map(d => d.id));
    const enable = devicesData.filter(d => keep.has(d.id) && !d.is_monitored).map(d => d.id);
    const disable = devicesData.filter(d => d.is_monitored && !keep.has(d.id)).map(d => d.id);
    if (!enable.length && !disable.length) return;
    if (!confirm(`Apply this preset to all devices? Enable ${enable.length}, disable ${disable.length}.`)) return;
    if (await setMonitoring(enable, true)) await setMonitoring(disable, false);
}

// Export to CSV
function exportToCSV() {
    const csv = [
        ['Name', 'IP Address', 'Status', 'Response Time', 'Last Seen', 'Monitoring'],
        ...devicesData.map(d => [
            d.display_name || d.hostname || 'Unknown',
            d.ip_address,
            d.status,
            d.latest_response_time || '',
            d.last_seen || '',
            d.is_monitored ? 'Enabled' : 'Disabled'
        ])
    ].map(row => row.map(cell => `"${cell}"`).join(',')).join('\n');

    const blob = new Blob([csv], { type: 'text/csv' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `network-devices-${new Date().toISOString().split('T')[0]}.csv`;
    a.click();
}

// Socket.IO handlers
function handleDeviceUpdate(data) {
    const index = devicesData.findIndex(d => d.id === data.id);
    if (index === -1) return;

    const prev = devicesData[index];
    const next = { ...prev, ...data };
    devicesData[index] = next;

    // A full re-render is only needed when list membership or sort order could change.
    const statusChanged = inventoryStatus(prev) !== inventoryStatus(next);
    const responseChanged = prev.latest_response_time !== next.latest_response_time;
    const lastSeenChanged = prev.last_seen !== next.last_seen;
    const needsResort =
        (filters.sortBy === 'status' && statusChanged) ||
        (filters.sortBy === 'response' && responseChanged) ||
        (filters.sortBy === 'lastseen' && lastSeenChanged);
    const filterMembershipChanged = (statusChanged && !!(filters.status || filters.search)) ||
        prev.is_monitored !== next.is_monitored || (lastSeenChanged && filters.monitoring === 'older');

    if (needsResort || filterMembershipChanged) {
        filterAndDisplayDevices();
        return;
    }

    const match = matchingDevices.indexOf(prev);
    if (match !== -1) matchingDevices[match] = next;
    updateDeviceCardInPlace(next);
}

// Patch a single card/row in place without rebuilding the grid.
function updateDeviceCardInPlace(device) {
    const statusClass = inventoryStatus(device);
    const responseTime = device.latest_response_time != null
        ? `${Math.round(device.latest_response_time)}ms`
        : '--';
    const lastSeen = formatLastSeen(device.last_seen);

    const card = document.querySelector(`.device-card[data-device-id="${device.id}"]`);
    if (card) {
        const dot = card.querySelector('.status-dot');
        if (dot) dot.className = `status-dot status-${statusClass}`;
        card.querySelector('.device-status-label').textContent = deviceStatusText(device, statusClass);
        const stats = card.querySelectorAll('.device-stats span');
        if (stats[0]) stats[0].innerHTML = `<i class="bi bi-lightning"></i> ${responseTime}`;
        if (stats[1]) stats[1].innerHTML = `<i class="bi bi-clock"></i> ${lastSeen}`;
    }

    const row = document.querySelector(`tr[data-device-id="${device.id}"]`);
    if (row) {
        const cells = row.querySelectorAll('td');
        const dot = cells[0] && cells[0].querySelector('.status-dot');
        if (dot) dot.className = `status-dot status-${statusClass}`;
        const label = cells[0]?.querySelector('.device-status-label');
        if (label) label.textContent = deviceStatusText(device, statusClass);
        if (filters.needsAttention) {
            if (cells[5]) cells[5].textContent = lastSeen;
            return;
        }
        if (cells[3]) cells[3].textContent = responseTime;
        if (cells[4]) cells[4].textContent = lastSeen;
    }
}

function handleMonitoringSummary(data) {
    // Server push carries the same keys as /api/monitoring/summary
    applySummary(data);
}
