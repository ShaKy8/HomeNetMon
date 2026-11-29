// @ts-check
// Browser checks for HomeNetMon. Scan tests mock fetch and Socket.IO.
// playwright.config.js requires BASE_URL (or CI) to keep the target explicit.
const { test, expect } = require('@playwright/test');

const PAGES = ['/', '/devices', '/alerts', '/analytics', '/network-map', '/security', '/settings', '/about'];

async function firstDeviceId(request) {
  const res = await request.get('/api/devices');
  expect(res.ok()).toBeTruthy();
  const body = await res.json();
  return body.devices && body.devices.length ? body.devices[0].id : null;
}

function collectPageErrors(page) {
  const errors = [];
  page.on('pageerror', (err) => errors.push(err.message));
  page.on('console', (msg) => {
    if (msg.type() !== 'error') return;
    // Health intentionally responds with 503 when a service is degraded or disabled in a preview.
    const degraded = msg.location().url.endsWith('/api/system/health') &&
      msg.text().startsWith('Failed to load resource: the server responded with a status of 503');
    if (!degraded) errors.push(msg.text());
  });
  return errors;
}

test.describe('Pages render without script errors', () => {
  for (const path of PAGES) {
    test(`${path} loads`, async ({ page }) => {
      const errors = collectPageErrors(page);
      const response = await page.goto(path);
      expect(response && response.status()).toBe(200);
      await expect(page.locator('nav').first()).toBeVisible();
      await page.waitForTimeout(1500);
      // CDN assets are blocked in some sandboxes; only script errors from our own code count.
      const own = errors.filter((e) => !/cdn\.jsdelivr|cdn\.socket\.io|fonts\.googleapis|ERR_/.test(e));
      expect(own, own.join('\n')).toEqual([]);
    });
  }

  test('device page renders its charts and performance card', async ({ page, request }) => {
    const id = await firstDeviceId(request);
    test.skip(id === null, 'no devices in this instance');
    const errors = collectPageErrors(page);
    await page.goto(`/device/${id}`);
    await expect(page.locator('#responseTimeChart')).toBeVisible();
    await expect(page.locator('#uptimeChart')).toBeVisible();
    await expect(page.locator('#performanceChart')).toBeVisible();
    await expect(page.locator('#ping-device-btn')).toBeAttached();   // inside an actions dropdown
    await page.waitForTimeout(1500);
    expect(errors.filter((e) => !/cdn\.|ERR_/.test(e))).toEqual([]);
  });
});

test.describe('Dashboard', () => {
  test('overview health stays usable without fetching inventory or external assets', async ({ page }) => {
    const now = new Date().toISOString();
    let inventoryRequests = 0;
    const external = [];
    await page.route('https://**', route => {
      external.push(route.request().url());
      return route.abort();
    });
    await page.route('**/api/devices', route => {
      inventoryRequests++;
      return route.fulfill({json: {devices: []}});
    });
    await page.route('**/api/monitoring/summary', route => route.fulfill({json: {
      devices_up: 1, monitored_devices: 2, critical_devices: 2, critical_devices_up: 1, active_alerts: 1,
      critical_attention: [{id: 7, name: '<Lab server>', last_seen: null}], timestamp: now,
    }}));
    await page.route('**/api/monitoring/wan?hours=1', route => route.fulfill({json: {
      last_check: now, check_interval: 60, gateway: {up: true}, internet: {up: false},
    }}));
    await page.route('**/api/system/health', route => route.fulfill({json: {threads: {}, status: 'healthy'}}));
    const errors = [];
    page.on('pageerror', error => errors.push(error.message));
    await page.goto('/', {waitUntil: 'domcontentloaded'});
    await expect(page.locator('#hero-internet')).toHaveText('Unreachable');
    await expect(page.locator('#overview-gateway')).toHaveText('Reachable');
    await expect(page.locator('#overview-critical')).toHaveText('1 of 2 online');
    await expect(page.locator('#overview-monitor')).toHaveText('Healthy');
    await expect(page.getByRole('link', {name: '<Lab server>', exact: true})).toHaveAttribute('href', '/device/7');
    await expect(page.getByRole('link', {name: 'Internet check failed'})).toBeVisible();
    expect(errors).toEqual([]);
    expect(external).toEqual([]);
    expect(inventoryRequests).toBe(0);
  });

  test('discovery status survives navigation and shows the final server result', async ({ page }) => {
    const now = new Date();
    const starting = new Date(now.getTime() - 15 * 60 * 1000).toISOString();
    const stamp = now.toISOString();
    let scan = null;
    let available = true;
    let starts = 0;
    await page.route('**/api/devices/scan-status', route => available ? route.fulfill({json: {
      timestamp: stamp, scan, scan_in_progress: scan?.status === 'running',
    }}) : route.fulfill({status: 503, json: {}}));
    await page.route('**/api/devices/scan-now', route => {
      expect(route.request().method()).toBe('POST');
      starts++;
      scan = {
        scan_id: 42, status: 'running', phase: 'sweep', phase_label: 'Sweeping the network',
        started_at: starting, updated_at: starting, finished_at: null, devices_found: 0, new_devices: 0,
      };
      return route.fulfill({json: {success: true, scan}});
    });

    await page.goto('/');
    await page.getByRole('button', {name: 'Discover devices'}).click();
    await expect(page.locator('#scan-phase-text')).toHaveText('Sweeping the network');
    await expect(page.locator('#scan-duration')).toContainText('15 min');
    available = false;
    await page.evaluate(() => window['checkScanStatus']());
    await expect(page.locator('#scan-phase-text')).toHaveText('Sweeping the network');
    await expect(page.locator('#scan-status')).toContainText('last known state');
    available = true;
    await page.goto('/alerts');
    await page.goto('/');
    await expect(page.getByRole('button', {name: 'Discovery running'})).toBeDisabled();
    await expect(page.locator('#scan-results')).toBeHidden();

    scan = {...scan, status: 'completed', phase: 'done', updated_at: stamp, finished_at: stamp, devices_found: 43, new_devices: 2};
    await page.reload();
    await expect(page.locator('#scan-phase-text')).toHaveText('Discovery complete');
    await expect(page.locator('#scan-results')).toBeVisible();
    await expect(page.locator('#devices-found')).toHaveText('43');
    await expect(page.locator('#new-devices')).toHaveText('2');
    await expect(page.getByRole('button', {name: 'Discover devices'})).toBeEnabled();
    expect(starts).toBe(1);
  });

  test('discovery history preserves the last success through newer runs and an offline fetch', async ({ page }) => {
    const stamp = '2026-11-29T18:10:00Z';
    let lastSuccess = {
      scan_id: 41, status: 'completed', finished_at: '2026-11-28T18:04:00Z',
      devices_found: 0, new_devices: 0, duration_seconds: 240, phase_seconds: {sweep: 200, merge: 0},
    };
    let recentRuns = [lastSuccess,
      {...lastSuccess, scan_id: 40, finished_at: '2026-11-27T18:06:05Z', duration_seconds: 365},
      {...lastSuccess, scan_id: 39, finished_at: '2026-11-26T18:05:00Z', duration_seconds: 300}];
    let scan = null;
    let online = true;
    await page.route('**/api/devices/scan-status', route => online ? route.fulfill({json: {
      timestamp: stamp, scan, last_success: lastSuccess, recent_runs: recentRuns,
      typical_duration: {min_seconds: 240, max_seconds: 365, sample_count: 3},
    }}) : route.fulfill({status: 503, json: {}}));

    await page.goto('/');
    const lastSuccessRow = page.locator('#scan-last-success');
    const finished = await page.evaluate(value => new Date(value).toLocaleString([], {
      dateStyle: 'medium', timeStyle: 'short',
    }), lastSuccess.finished_at);
    await expect(lastSuccessRow).toContainText(`${finished} · 0 found · 0 new`);
    await expect(page.locator('#scan-phase-text')).toHaveText('No discovery running');
    await expect(page.locator('#scan-duration-range')).toHaveText('Recorded duration range · 4 min 0 sec to 6 min 5 sec from 3 successful runs');
    await page.getByText('Recent discovery runs', {exact: true}).click();
    const runs = page.locator('#scan-history-runs li');
    await expect(runs).toHaveCount(3);
    await expect(runs.first()).toContainText('Discovery complete');
    await expect(page.locator('#scan-history-phases')).toContainText('Network sweep 3 min 20 sec · Merge results 0 sec');

    scan = {scan_id: 42, status: 'running', phase: 'process', phase_label: 'Processing devices',
      started_at: '2026-11-29T18:00:00Z', devices_found: 3, devices_processed: 1, new_devices: 0};
    await page.evaluate(() => window['checkScanStatus']());
    await expect(page.locator('#scan-status')).toHaveText('1 of 3 devices processed');
    await expect(page.locator('#scan-results')).toBeHidden();
    await expect(lastSuccessRow).toBeVisible();

    scan = {...scan, status: 'failed', finished_at: stamp, message: 'Discovery could not save results.'};
    recentRuns = [scan, ...recentRuns];
    await page.evaluate(() => window['checkScanStatus']());
    await expect(page.locator('#scan-phase-text')).toHaveText('Discovery failed');
    await expect(page.locator('#scan-status')).toHaveText('Discovery could not save results.');
    await expect(lastSuccessRow).toBeVisible();
    await expect(runs.first()).toContainText('Discovery failed');
    await expect(runs.first()).not.toContainText('found');

    scan = {...scan, scan_id: 43, status: 'partial', message: 'Sweep failed. Neighbor-table results only.',
      duration_seconds: 23, phase_seconds: {neighbor_table: 0.2, sweep: 21}};
    recentRuns = [scan, ...recentRuns];
    await page.evaluate(() => window['checkScanStatus']());
    await expect(page.locator('#scan-status')).toHaveText('Sweep failed. Neighbor-table results only.');
    await expect(page.locator('#scan-results')).toContainText('3 found · 0 new');
    await expect(lastSuccessRow).toBeVisible();
    await expect(runs.first()).toContainText('Partial discovery');
    await expect(runs.first()).toContainText('3 found · 0 new · 23 sec');
    await expect(page.locator('#scan-history-phases')).toContainText('Neighbor table 0.2 sec · Network sweep 21 sec');

    online = false;
    await page.evaluate(() => window['checkScanStatus']());
    await expect(page.locator('#scan-status')).toContainText('last known state');
    await expect(lastSuccessRow).toBeVisible();
    await expect(runs.first()).toContainText('Partial discovery');

    online = true;
    scan = lastSuccess = {...lastSuccess, scan_id: 44, finished_at: stamp};
    recentRuns = [scan, ...recentRuns].slice(0, 5);
    await page.evaluate(() => window['checkScanStatus']());
    await expect(page.locator('#scan-results')).toContainText('0 found · 0 new');
    await expect(lastSuccessRow).toBeHidden();
    const latestFinish = await page.evaluate(value => new Date(value).toLocaleString([], {
      dateStyle: 'medium', timeStyle: 'short',
    }), stamp);
    await expect(page.locator('#scan-status')).toHaveText(`Finished ${latestFinish}`);

    await page.setViewportSize({width: 390, height: 844});
    await page.addInitScript(() => localStorage.setItem('homenetmon-theme', 'dark'));
    await page.reload();
    await expect(page.locator('html')).toHaveAttribute('data-bs-theme', 'dark');
    await page.getByText('Recent discovery runs', {exact: true}).click();
    await expect(runs).toHaveCount(5);
    await expect(page.locator('#scan-history-phases')).toBeVisible();
    expect(await page.locator('#discovery').evaluate(panel => panel.scrollWidth <= panel.clientWidth + 1)).toBeTruthy();
  });

  test('discovery history distinguishes a small sample from an older response', async ({ page }) => {
    let history = {last_success: null, recent_runs: [], typical_duration: null};
    await page.route('**/api/devices/scan-status', route => route.fulfill({json: {scan: null, ...history}}));

    await page.goto('/');
    await page.getByText('Recent discovery runs', {exact: true}).click();
    await expect(page.locator('#scan-duration-range')).toHaveText('More successful runs are needed to show a duration range.');
    await expect(page.getByText('No discovery runs recorded yet.')).toBeVisible();
    await expect(page.locator('#scan-last-success')).toBeHidden();

    history = {};
    await page.evaluate(() => window['checkScanStatus']());
    await expect(page.getByText('Discovery history is unavailable.')).toBeVisible();
    await expect(page.locator('#scan-duration-range')).toBeHidden();
    await expect(page.getByRole('button', {name: 'Discover devices'})).toBeEnabled();
  });

  test('reload data sends no probe', async ({ page }) => {
    const apiWrites = [];
    page.on('request', request => {
      if (request.method() !== 'GET' && new URL(request.url()).pathname.startsWith('/api/')) {
        apiWrites.push(request.url());
      }
    });
    await page.goto('/');
    const reloaded = page.waitForRequest(request => request.url().endsWith('/api/monitoring/summary'));
    await page.getByRole('button', {name: 'Reload data'}).click();
    await reloaded;
    expect(apiWrites).toEqual([]);
  });

  test('device inventory searches across monitoring states and previews only matching changes', async ({ page }) => {
    const now = new Date().toISOString();
    const old = new Date(Date.now() - 180 * 86400000).toISOString();
    const records = [
      {id: 91, display_name: 'Garden camera', ip_address: '192.168.1.91', device_type: 'camera', status: 'up', is_monitored: true, last_seen: now},
      {id: 92, display_name: 'Old printer', ip_address: '192.168.1.92', device_type: 'printer', status: 'down', is_monitored: false, last_seen: old},
      {id: 93, display_name: 'Desk computer', ip_address: '192.168.1.93', device_type: 'computer', status: 'up', is_monitored: true, last_seen: now},
    ];
    const writes = [];
    await page.route('**/api/devices', route => route.fulfill({json: {devices: records}}));
    await page.route('**/api/devices/bulk-update', route => {
      writes.push(route.request().postDataJSON());
      return route.fulfill({json: {message: 'Updated'}});
    });
    await page.goto('/devices?search=printer');
    await expect(page.getByRole('link', {name: 'Old printer', exact: true})).toHaveAttribute('href', '/device/92');
    await expect(page.getByRole('link', {name: 'Garden camera', exact: true})).toHaveCount(0);
    await page.locator('#status-filter').selectOption('down');
    await expect(page.locator('#device-count')).toHaveText('0');
    await page.locator('#status-filter').selectOption('unmonitored');
    await page.locator('#monitoring-scope').selectOption('older');
    await expect(page.locator('#device-count')).toHaveText('1');
    await page.locator('#toggle-advanced').click();
    let prompt = '';
    page.once('dialog', dialog => { prompt = dialog.message(); return dialog.dismiss(); });
    await page.locator('#bulk-enable').click();
    expect(prompt).toMatch(/1 device matching these filters/);
    expect(writes).toEqual([]);
    page.once('dialog', dialog => dialog.accept());
    await page.locator('#bulk-enable').click();
    await expect.poll(() => writes).toEqual([{device_ids: [92], is_monitored: true}]);
    await page.getByRole('button', {name: 'Grid view'}).click();
    const device = page.locator('a.device-card').filter({hasText: 'Old printer'});
    await expect(device).toContainText('Not monitored');
    await expect(device).toHaveAttribute('href', '/device/92');
  });

  test('navigation links point at live pages', async ({ page }) => {
    await page.goto('/');
    for (const href of PAGES.filter((p) => p !== '/about')) {
      await expect(page.locator(`nav a[href="${href}"]`).first()).toBeVisible();
    }
  });
});

test.describe('Alerts page', () => {
  test('exact alerts and device return links preserve context', async ({ page }) => {
    const alert = {
      id: 11, device_id: 42, device_name: 'Example router', alert_type: 'wan_down',
      title: 'Internet check failed', message: 'The gateway answered', severity: 'critical',
      created_at: '2025-01-01T00:00:00Z', resolved: true,
    };
    await page.route('**/api/monitoring/alerts?*', route => {
      const query = new URL(route.request().url()).searchParams;
      const exact = query.get('alert_id');
      const alerts = exact === '11' || query.get('device_id') === '42' ? [alert] : [];
      return route.fulfill({json: {alerts, pagination: {page: 1, pages: 1, total: alerts.length}}});
    });

    await page.goto('/alerts?device_id=42&status=resolved&hours=720&severity=critical&q=router');
    await expect(page.getByRole('link', {name: 'Internet check failed'})).toHaveAttribute('href', '/alerts?alert_id=11&device_id=42');
    await expect(page.locator('#ack-all-btn')).toBeDisabled();
    await expect(page.locator('#global-alert-delete')).toBeHidden();
    await page.getByRole('link', {name: 'Example router', exact: true}).click();
    await page.getByRole('link', {name: 'Back to alerts'}).click();
    await expect(page.locator('#search-input')).toHaveValue('router');
    await expect(page.locator('#status-filter')).toHaveValue('resolved');
    await expect(page.locator('#time-filter')).toHaveValue('720');
    await expect(page.locator('#severity-filter')).toHaveValue('critical');
    await page.getByRole('link', {name: 'Internet check failed'}).click();
    await expect(page.getByText('Linked alert', {exact: true})).toBeVisible();
    await expect(page.getByText('The gateway answered')).toBeVisible();

    await page.goto('/alerts?alert_id=99&alert_type_prefix=security_');
    await expect(page.getByText('This alert is no longer available')).toBeVisible();
    await expect(page.getByRole('link', {name: 'Open Security'})).toHaveAttribute('href', '/security');
  });

  test('offers every severity and status and shows the count facets', async ({ page }) => {
    await page.goto('/alerts');
    for (const sev of ['critical', 'high', 'warning', 'medium', 'low', 'info']) {
      await expect(page.locator(`#severity-filter option[value="${sev}"]`)).toHaveCount(1);
    }
    for (const status of ['active', 'unacknowledged', 'acknowledged', 'resolved', 'all']) {
      await expect(page.locator(`#status-filter option[value="${status}"]`)).toHaveCount(1);
    }
    await expect(page.locator('#alerts-facets')).not.toBeEmpty({ timeout: 15000 });
  });
});

test.describe('Redesigned workspaces', () => {
  test('Trends preserves the selected range and labels the host bandwidth cap', async ({ page }) => {
    await page.goto('/analytics?hours=720#bandwidth');
    await expect(page.locator('#analytics-range')).toHaveValue('720');
    await expect(page.locator('#trends-bandwidth-note')).toContainText('limited to 7 days');
    await page.getByRole('tab', {name: 'Performance'}).click();
    await expect(page).toHaveURL(/hours=720#performance/);
    await expect(page.locator('#analytics-range')).toHaveValue('720');
    await page.getByRole('tab', {name: 'Host bandwidth'}).click();
    await expect(page.locator('#trends-bandwidth-note')).toContainText('Host network interfaces');
  });

  test('Security distinguishes unscanned coverage from zero observed ports', async ({ page }) => {
    await page.route('**/api/security/network-overview?**', route => route.fulfill({json: {
      network_overview: {
        total_devices: 3, scanned_devices: 0, total_open_ports: 0, open_findings: 1,
        high_risk_devices: 1, last_completed_at: null, devices: [],
      },
    }}));
    await page.goto('/security');
    await expect(page.locator('#security-coverage-note')).toContainText('No completed device scans');
    await expect(page.locator('#devices-scanned')).toHaveText('0 / 3');
    await expect(page.locator('#total-open-ports')).toHaveText('—');
    await expect(page.locator('#security-open-findings')).toHaveText('1');
  });

  test('System shows degraded health returned with HTTP 503', async ({ page }) => {
    await page.route('**/api/system/health', route => route.fulfill({status: 503, json: {
      success: false, status: 'degraded', stale_threads: ['DeviceMonitor'],
      threads: {DeviceMonitor: {alive: true, stale: true, last_heartbeat_ago_s: 3600}},
      retention: {}, watchdog: {installed: false},
    }}));
    await page.goto('/about');
    await expect(page.locator('#thread-health-summary')).toContainText('1 of 1 services need attention');
    await expect(page.getByText('DeviceMonitor', {exact: true})).toBeVisible();
    await expect(page.locator('#thread-health-summary')).not.toContainText('Could not load');
  });
});

test.describe('API smoke', () => {
  const routes = [
    ['/api/system/health', 'threads'],
    ['/api/devices', 'devices'],
    ['/api/monitoring/summary', 'monitored_devices'],
    ['/api/monitoring/alerts?per_page=1', 'pagination'],
    ['/api/monitoring/wan', 'status'],
    ['/api/analytics/topology/visualization', 'visualization'],
    ['/api/config', 'runtime_config'],
  ];
  for (const [path, key] of routes) {
    test(`${path} answers with ${key}`, async ({ request }) => {
      const res = await request.get(path);
      expect([200, 503]).toContain(res.status());
      expect(await res.json()).toHaveProperty(key);
    });
  }

  test('unsafe requests without a CSRF token are refused', async ({ request }) => {
    const res = await request.post('/api/devices/ping-all', { data: {} });
    expect(res.status()).toBe(403);
  });

  test('security headers are present', async ({ request }) => {
    const res = await request.get('/');
    const headers = res.headers();
    expect(headers['x-content-type-options']).toBe('nosniff');
    expect(headers['content-security-policy']).toBeTruthy();
  });
});

test.describe('2.9.0 UI fixes', () => {
  test('device page range buttons change the response chart', async ({ page, request }) => {
    const id = await firstDeviceId(request);
    test.skip(id === null, 'no devices in this instance');
    await page.goto(`/device/${id}`);
    await expect(page.locator('.time-period-btn.active:not(.perf-range-btn)')).toHaveAttribute('data-period', '24');
    const seen = [];
    page.on('request', (req) => { if (req.url().includes('/api/monitoring/data')) seen.push(req.url()); });
    await page.locator('.time-period-btn[data-period="168"]').click();
    await page.waitForTimeout(1500);
    expect(seen.some((u) => /hours=168/.test(u))).toBeTruthy();
    await expect(page.locator('.time-period-btn.active:not(.perf-range-btn)')).toHaveAttribute('data-period', '168');
  });

  test('needs-attention switch shows inline editors', async ({ page }) => {
    await page.goto('/devices');
    await page.locator('#needs-attention').check();
    await page.waitForTimeout(1000);
    await expect(page.locator('#devices-table-view')).toBeVisible();
    const rows = page.locator('tr.triage-row');
    const count = await rows.count();
    const noDevices = await page.locator('#no-devices').isVisible();
    expect(count > 0 || noDevices).toBeTruthy();
    if (count > 0) {
      await expect(rows.first().locator('select.triage-type')).toBeVisible();
      await expect(rows.first().locator('input.triage-name')).toBeVisible();
    }
  });

  test('network map filters keep nodes on screen', async ({ page }) => {
    await page.goto('/network-map');
    await page.waitForTimeout(4000);
    const before = await page.locator('svg .node, svg g.node, svg circle').count();
    test.skip(before === 0, 'no nodes rendered (empty instance or CDN blocked)');
    await page.locator('#status-unknown').uncheck();
    await page.waitForTimeout(1000);
    await page.locator('#status-unknown').check();
    await page.waitForTimeout(1000);
    const after = await page.locator('svg .node, svg g.node, svg circle').count();
    expect(after).toBe(before);
  });

  test('failed-delivery badge only shows when the API reports failures', async ({ page, request }) => {
    const res = await request.get('/api/notifications/history?hours=168&status=failed&per_page=1');
    expect(res.ok()).toBeTruthy();
    const total = (await res.json()).pagination.total;
    await page.goto('/alerts');
    await page.waitForTimeout(1500);
    const badge = page.locator('#notification-failures-badge');
    if (total > 0) {
      await expect(badge).toBeVisible();
      await expect(badge).toHaveText(`${total} failed`);
    } else {
      await expect(badge).toBeHidden();
    }
  });
});
