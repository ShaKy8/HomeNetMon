// @ts-check
// Browser checks for HomeNetMon. Scan tests mock fetch and Socket.IO.
// playwright.config.js requires BASE_URL (or CI) to keep the target explicit.
const { test, expect } = require('@playwright/test');

const PAGES = ['/', '/devices', '/alerts', '/analytics', '/network-map', '/security', '/settings', '/about'];

async function deviceWithRecentReply(request) {
  const res = await request.get('/api/devices');
  expect(res.ok()).toBeTruthy();
  const body = await res.json();
  const since = Date.now() - 24 * 3600000;
  return body.devices?.find(device => device.latest_response_time != null && Date.parse(device.latest_check) > since)?.id ?? null;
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

  test('device page renders a stable Ping history chart on desktop and phone', async ({ page, request }) => {
    const id = await deviceWithRecentReply(request);
    test.skip(id === null, 'no device with a timed reply in the chart window');
    const errors = collectPageErrors(page);
    await page.addInitScript(() => localStorage.setItem('homenetmon-theme', 'dark'));
    await page.route(`**/api/devices/${id}/ping`, route => {
      expect(route.request().method()).toBe('POST');
      return route.fulfill({json: {success: true, message: 'Ping reply recorded'}});
    });
    await page.goto(`/device/${id}`);
    const chart = page.locator('#ping-history-chart');
    await expect(page.getByRole('heading', {name: 'Ping history', exact: true})).toBeVisible();
    await expect(chart).toBeVisible();
    await expect.poll(() => page.evaluate(() => Boolean(window['Chart']?.getChart('ping-history-chart')))).toBeTruthy();
    await expect(page.locator('#device-performance-evidence')).toHaveJSProperty('open', false);
    await expect(page.locator('html')).toHaveAttribute('data-bs-theme', 'dark');

    const stableChartSize = async () => {
      const before = await chart.boundingBox();
      expect(before?.height).toBeGreaterThan(100);
      for (const delay of [375, 400]) {
        await page.waitForTimeout(delay);   // Watch for Chart.js' earlier resize feedback loop.
        const after = await chart.boundingBox();
        expect(Math.abs(after.width - before.width)).toBeLessThanOrEqual(2);
        expect(Math.abs(after.height - before.height)).toBeLessThanOrEqual(2);
      }
      return before.width;
    };
    const desktopWidth = await stableChartSize();
    await page.setViewportSize({width: 390, height: 844});
    await expect.poll(async () => (await chart.boundingBox()).width).toBeLessThan(desktopWidth);
    await stableChartSize();
    expect(await page.locator('body').evaluate(body => body.scrollWidth <= body.clientWidth + 1)).toBeTruthy();

    await page.getByRole('button', {name: 'Device Control'}).click();
    for (const name of ['Ping Device', 'Wake on LAN', 'Port Scan', 'Discover Info', 'Traceroute']) {
      await expect(page.getByRole('link', {name: new RegExp(`${name}$`)})).toBeVisible();
    }
    await page.getByRole('link', {name: /Ping Device$/}).click();
    await expect(page.locator('#device-diagnostic-result')).toContainText('Ping reply recorded');
    await expect(page.getByRole('button', {name: 'Edit', exact: true})).toBeVisible();
    expect(errors.filter((e) => !/cdn\.|ERR_/.test(e))).toEqual([]);
  });
});

test.describe('Dashboard', () => {
  test('overview health stays usable without fetching inventory or external assets', async ({ page }) => {
    const now = new Date().toISOString();
    await page.addInitScript(() => localStorage.setItem('homenetmon-overview-checked-at', 'invalid'));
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
    await page.route('**/api/monitoring/overview*', route => {
      expect(new URL(route.request().url()).searchParams.has('since')).toBeFalsy();
      return route.fulfill({status: 503, json: {}});
    });
    const errors = [];
    page.on('pageerror', error => errors.push(error.message));
    await page.goto('/', {waitUntil: 'domcontentloaded'});
    await expect(page.locator('#hero-internet')).toHaveText('Unreachable');
    await expect(page.locator('#overview-gateway')).toHaveText('Reachable');
    await expect(page.locator('#overview-critical')).toHaveText('1 of 2 online');
    await expect(page.locator('#overview-monitor')).toHaveText('Healthy');
    await expect(page.getByRole('link', {name: '<Lab server>', exact: true})).toHaveAttribute('href', '/device/7');
    await expect(page.getByRole('link', {name: 'Internet check failed'})).toBeVisible();
    await expect(page.getByRole('link', {name: '1 unresolved alert'})).toBeVisible();
    await expect(page.getByText('Recent activity is unavailable.')).toBeVisible();
    expect(errors).toEqual([]);
    expect(external).toEqual([]);
    expect(inventoryRequests).toBe(0);
  });

  test('overview shows actionable alerts, timed connection evidence, and a persistent check', async ({ page }) => {
    const now = new Date().toISOString();
    const asOf = now.replace('Z', '456Z');
    const yesterday = new Date(Date.now() - 86400000).toISOString();
    const severalMinutesAgo = new Date(Date.now() - 8 * 60000).toISOString();
    const emptyChanges = {problems: {count: 0, items: []}, recoveries: {count: 0, items: []}, devices: {count: 0, items: []}};
    const offline = {title: 'Device offline', message: 'Three checks failed for <Lab server>.', severity: 'high',
      first_at: yesterday, last_at: now, count: 2, recent_count: 4, alert_id: 21, device_id: 7,
      device_name: '<Lab server>', alert_type: 'device_down', acknowledged: false};
    const wanAlert = {title: 'Internet down', message: 'The external check did not respond.', severity: 'critical',
      first_at: now, last_at: now, count: 1, alert_id: 22, alert_type: 'wan_down'};
    const slow = {title: 'High latency', message: 'Latency exceeded the threshold.', severity: 'warning',
      first_at: now, last_at: now, count: 1, recent_count: 3, alert_id: 24, device_id: 8,
      device_name: 'Desk camera', alert_type: 'high_latency'};
    const cutoffs = [];
    let checkedAt = now;
    let internetUp = false;
    await page.route('**/api/monitoring/summary', route => route.fulfill({json: {
      timestamp: now, critical_devices: 2, critical_devices_up: 1, active_alerts: 4,
      critical_attention: [{id: 7, name: '<Lab server>'}],
    }}));
    await page.route('**/api/monitoring/wan?hours=1', route => route.fulfill({json: {
      last_check: checkedAt, check_interval: 60, gateway: {up: true}, internet: {up: internetUp},
    }}));
    await page.route('**/api/system/health', route => route.fulfill({json: {threads: {}, status: 'healthy'}}));
    await page.route('**/api/monitoring/overview*', route => {
      const since = new URL(route.request().url()).searchParams.get('since');
      cutoffs.push(since);
      return route.fulfill({json: {
        as_of: asOf, since: since || yesterday, capped: false, issues: [wanAlert, offline, slow], issue_count: 3, open_alerts: 4,
        connectivity: {alert_id: 22, alert_type: 'wan_down', started_at: now, related_count: 1,
          related_devices: [{id: 7, name: '<Lab server>', alert_id: 21, at: now}]},
        changes: since ? emptyChanges : {
          problems: {count: 1, items: [{...offline, happened_at: now}]},
          recoveries: {count: 1, items: [{title: 'Device back online', alert_id: 23, happened_at: now}]},
          devices: {count: 2, items: [{title: 'Desk camera', device_id: 8, happened_at: now}, {
            title: 'IP address changed', device_name: 'Gateway', device_id: 9, alert_type: null,
            message: '192.168.1.10 → 192.168.1.11', happened_at: now,
          }]},
        },
      }});
    });

    await page.goto('/');
    const issues = page.locator('#overview-issues');
    await expect(issues).not.toContainText('4 unresolved alerts');
    await expect(issues.getByRole('link', {name: 'Device offline · <Lab server>'})).toHaveAttribute('href',
      '/alerts?device_id=7&alert_type=device_down&status=active');
    await expect(issues.locator('li').filter({hasText: 'Device offline'}).getByRole('link', {name: 'Latest alert'})).toHaveAttribute('href',
      '/alerts?alert_id=21&device_id=7&alert_type=device_down&status=active');
    await expect(issues.getByRole('link', {name: 'High latency · Desk camera'})).toHaveAttribute('href',
      '/alerts?device_id=8&alert_type=high_latency&status=all&hours=168');
    await expect(issues.locator('li').filter({hasText: 'High latency'}).getByRole('link', {name: 'Latest alert'})).toHaveAttribute('href',
      '/alerts?alert_id=24&device_id=8&alert_type=high_latency&status=active');
    await expect(issues.getByRole('link', {name: 'Device details'})).toHaveAttribute('href', '/device/7');
    await expect(issues).toContainText('High · 2 open alerts · 4 reports in 7 days');
    await expect(issues).toContainText('Three checks failed for <Lab server>.');
    await expect(issues.getByRole('link', {name: 'Internet down'})).toHaveAttribute('href',
      '/alerts?alert_id=22&alert_type=wan_down&status=active');

    const connection = page.getByRole('region', {name: 'Connection evidence'});
    await expect(connection).toContainText('Gateway reachable · Internet unreachable · Checked');
    await expect(connection).toContainText('1 possible related device alert close in time');
    await expect(connection.getByRole('link', {name: '<Lab server>'})).toHaveAttribute('href',
      '/alerts?alert_id=21&device_id=7&alert_type=device_down&status=all');
    await expect(connection.getByRole('link', {name: /^Internet alert/})).toHaveAttribute('href',
      '/alerts?alert_id=22&alert_type=wan_down&status=all');
    await expect(connection.getByRole('link', {name: 'Incident evidence'})).toHaveAttribute('href',
      '/analytics?incident=22#incidents');

    const changes = page.getByRole('region', {name: 'Since your last check'});
    await expect(changes).toContainText('Past 24 hours');
    await expect(changes.getByRole('heading', {name: '1 problem report'})).toBeVisible();
    await expect(changes.getByRole('heading', {name: '1 recovery'})).toBeVisible();
    await expect(changes.getByRole('heading', {name: '2 device changes'})).toBeVisible();
    await expect(changes.getByRole('link', {name: 'Device back online'})).toHaveAttribute('href', '/alerts?alert_id=23&status=all');
    await expect(changes.getByRole('link', {name: 'Desk camera'})).toHaveAttribute('href', '/device/8');
    await expect(changes.getByRole('link', {name: 'IP address changed · Gateway'})).toHaveAttribute('href', '/device/9');
    await expect(changes).toContainText('192.168.1.10 → 192.168.1.11');
    await changes.getByRole('button', {name: 'Mark checked'}).click();
    await expect(changes.getByRole('heading', {name: '0 problem reports'})).toBeVisible();
    await expect(changes.getByRole('status')).toHaveText('Marked checked in this browser.');
    expect(cutoffs.at(-1)).toBe(asOf);
    await page.reload();
    await expect(changes.getByRole('heading', {name: '0 problem reports'})).toBeVisible();
    expect(cutoffs.at(-1)).toBe(asOf);

    checkedAt = severalMinutesAgo;
    await page.getByRole('button', {name: 'Reload data'}).click();
    await expect(page.locator('#hero-internet')).toHaveText('Check is stale');
    await expect(connection).toBeHidden();
    checkedAt = now;
    internetUp = true;
    await page.getByRole('button', {name: 'Reload data'}).click();
    await expect(page.locator('#hero-internet')).toHaveText('Reachable');
    await expect(connection).toBeHidden();
    await expect(issues).toContainText('Latest connection check passed');
    await page.setViewportSize({width: 390, height: 844});
    await expect(changes.getByRole('button', {name: 'Mark checked'})).toBeVisible();
    expect(await page.locator('.overview').evaluate(panel => panel.scrollWidth <= panel.clientWidth + 1)).toBeTruthy();
  });

  test('overview distinguishes paired WAN misses, an unknown gateway, and timed DNS evidence', async ({ page }) => {
    const now = new Date().toISOString();
    let secondaryUp = true;
    let gatewayUp = null;
    let issues = [];
    let wanRequests = 0;
    await page.route('**/api/monitoring/wan?hours=1', route => {
      wanRequests++;
      return route.fulfill({json: {
        last_check: now, check_interval: 60, gateway: {up: gatewayUp},
        internet: {up: secondaryUp, primary_up: false, target: '1.1.1.1', secondary: {up: secondaryUp, target: '8.8.8.8'}},
        active_alert_id: secondaryUp ? null : 91, active_alert_type: secondaryUp ? null : 'wan_down',
        service_checks: {monitors: [
          {id: 'legacy-dns', kind: 'dns', name: 'DNS lookup', target: 'example.com', enabled: true,
            latest: {up: true, checked_at: now, detail: 'Resolved an IPv4 address'}},
        ]},
      }});
    });
    await page.route('**/api/monitoring/overview*', route => route.fulfill({json: {
      as_of: now, issues, issue_count: issues.length, connectivity: null,
    }}));
    await page.goto('/');
    const evidence = page.getByRole('region', {name: 'Connection evidence'});
    await expect(page.locator('#hero-internet')).toHaveText('Secondary replied');
    await expect(page.locator('#overview-gateway')).toHaveText('Status unknown');
    await expect(evidence).toContainText('Gateway unknown · Internet reachable');
    await expect(evidence).toContainText('Primary 1.1.1.1 missed · Secondary 8.8.8.8 replied');
    await expect(evidence).toContainText('Latest DNS · DNS lookup · Resolved · Checked');
    await expect(evidence.getByRole('link', {name: 'Incident evidence'})).toBeHidden();

    secondaryUp = false;
    await page.getByRole('button', {name: 'Reload data'}).click();
    await expect(page.locator('#hero-internet')).toHaveText('Both targets missed');
    await expect(evidence).toContainText('Gateway unknown · No external replies');
    await expect(evidence).toContainText('Primary 1.1.1.1 missed · Secondary 8.8.8.8 missed');
    await expect(evidence.getByRole('link', {name: 'Incident evidence'})).toHaveAttribute('href',
      '/analytics?incident=91#incidents');
    expect(wanRequests).toBe(2);

    gatewayUp = false;
    issues = [{title: 'Internet check failed', message: 'Both external targets missed.', alert_type: 'wan_down',
      alert_id: 91, count: 1, recent_count: 1, first_at: now, last_at: now}];
    await page.getByRole('button', {name: 'Reload data'}).click();
    await expect(evidence).toContainText('Gateway unreachable · No external replies');
    const issueList = page.locator('#overview-issues');
    await expect(issueList.getByRole('link', {name: 'Internet check failed'})).toHaveCount(1);
    await expect(issueList.getByRole('link', {name: 'Gateway is unreachable'})).toHaveCount(0);
    await expect(evidence.getByRole('link', {name: 'Incident evidence'})).toHaveAttribute('href',
      '/analytics?incident=91#incidents');
    expect(wanRequests).toBe(3);
  });

  test('overview shows a single quality warning and keeps comparisons current without extra polling', async ({ page }) => {
    const now = new Date().toISOString();
    const probe = (target, reasons, recent, baseline) => ({
      target, state: 'degraded', reasons, last_sample_at: now, recent, baseline,
    });
    const quality = {
      evaluated_at: now, recent_minutes: 30, baseline_days: 7, stale_after_s: 180,
      gateway: probe('192.168.1.1', ['latency'], {samples: 30, misses: 1, median_ms: 28.2},
        {samples: 112, misses: 2, median_ms: 2}),
      external: probe('1.1.1.1', ['misses'], {samples: 30, misses: 8, median_ms: 17},
        {samples: 112, misses: 2, median_ms: 16}),
    };
    let wanRequests = 0;
    await page.route('**/api/monitoring/wan?hours=1', route => {
      wanRequests++;
      return route.fulfill({json: {last_check: now, check_interval: 60, quality, gateway: {up: true}, internet: {up: true}}});
    });
    await page.route('**/api/monitoring/overview*', route => route.fulfill({json: {as_of: now, issues: [], issue_count: 0}}));
    await page.setViewportSize({width: 390, height: 844});
    await page.goto('/');
    const warning = page.getByRole('link', {name: 'Connection quality below usual'});
    const panel = page.getByRole('region', {name: 'Connection quality'});
    const gateway = page.locator('#overview-quality-gateway');
    const external = page.locator('#overview-quality-external');
    await expect(warning).toHaveCount(1);
    await expect(page.locator('#overview-issues')).toContainText('Gateway saw slower replies · External saw more missed replies');
    await warning.click();
    await expect(page).toHaveURL(/#overview-quality$/);
    await expect(panel).toContainText('Last 30 min');
    await expect(panel).toContainText('Earlier 7 days');
    await expect(gateway).toContainText(/28.2 ms median.*1 of 30 missed/);
    await expect(gateway).toContainText(/2 ms median.*2 of 112 missed/);
    await expect(external).toContainText(/17 ms median.*8 of 30 missed/);
    expect(await panel.evaluate(element => element.scrollWidth <= element.clientWidth + 1)).toBeTruthy();

    await page.waitForFunction(() => window['liveSocket']()?.connected);
    const pushWan = data => page.evaluate(event => window['liveSocket']().onevent({data: ['wan_status', event]}), {
      last_check: now, gateway_up: true, internet_up: true, ...data,
    });
    await pushWan({quality: {...quality, gateway: {...quality.gateway, state: 'normal'}, external: {...quality.external, state: 'normal'}}});
    await expect(warning).toHaveCount(0);
    await pushWan({quality: {...quality,
      gateway: {...quality.gateway, state: 'insufficient'}, external: {...quality.external, state: 'stale'},
    }});
    await expect(gateway).toContainText('Not enough samples');
    await expect(external).toContainText('Samples are stale');
    await expect(warning).toHaveCount(0);
    await pushWan({quality, internet_up: false, active_alert_id: 317, active_alert_type: 'wan_down'});
    await expect(page.getByRole('link', {name: 'Internet check failed'})).toBeVisible();
    await expect(warning).toHaveCount(0);
    await pushWan({quality: {...quality, evaluated_at: new Date(Date.now() - 480000).toISOString()}});
    await expect(panel).toContainText('These measurements are stale.');
    await expect(warning).toHaveCount(0);
    expect(wanRequests).toBe(1);
  });

  test('overview labels the capped window and accepts a check when browser storage is blocked', async ({ page }) => {
    const asOf = new Date().toISOString();
    const thirtyDaysAgo = new Date(Date.now() - 30 * 86400000).toISOString();
    const old = new Date(Date.now() - 60 * 86400000).toISOString();
    await page.addInitScript(value => {
      localStorage.setItem('homenetmon-overview-checked-at', value);
      const setItem = Storage.prototype.setItem;
      Storage.prototype.setItem = function(key, val) {
        if (key === 'homenetmon-overview-checked-at') throw new Error('Storage blocked');
        setItem.call(this, key, val);
      };
    }, old);
    const cutoffs = [];
    await page.route('**/api/monitoring/overview*', route => {
      const since = new URL(route.request().url()).searchParams.get('since');
      cutoffs.push(since);
      return route.fulfill({json: {as_of: asOf, since: since === old ? thirtyDaysAgo : since, capped: since === old,
        issues: [], issue_count: 0, open_alerts: 0, connectivity: null,
        changes: {problems: {count: 0, items: []}, recoveries: {count: 0, items: []}, devices: {count: 0, items: []}},
      }});
    });
    await page.goto('/');
    await expect(page.locator('#overview-changes-window')).toContainText('Past 30 days');
    expect(cutoffs.at(-1)).toBe(old);
    await page.getByRole('button', {name: 'Mark checked'}).click();
    await expect(page.locator('#overview-check-status')).toContainText('Marked checked for this visit');
    await expect(page.locator('#overview-changes-window')).toHaveText(/^Since /);
    expect(cutoffs.at(-1)).toBe(asOf);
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
    await page.route('**/socket.io/**', route => route.abort());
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

test.describe('Service checks and availability', () => {
  test('named service checks retain details on refresh and expose durable history', async ({ page }) => {
    const current = new Date().toISOString();
    const earlier = new Date(Date.now() - 150000).toISOString();
    const monitor = {id: 'media', kind: 'http', name: 'Media <server>', enabled: true, status: 'up',
      target: 'http://192.168.1.10/', latest: {up: true, checked_at: current, detail: 'HTTP 200', response_ms: 23},
      history: {hours: 24, availability_pct: 75, successful_checks: 3, total_checks: 4, avg_response_ms: 27,
        last_outage_at: earlier, last_recovery_at: current, events: [
          {transition: 'recovery', checked_at: current, detail: 'HTTP 200'},
          {transition: 'outage', checked_at: earlier, detail: 'HTTP request timed out'},
        ]}};
    await page.route('**/api/monitoring/wan?hours=1', route => {
      const {history, ...state} = monitor;
      return route.fulfill({json: {
        last_check: current, gateway: {up: true}, internet: {up: true},
        service_checks: {check_interval: 120, monitors: [state]},
      }});
    });
    let historyRequests = 0;
    await page.route('**/api/monitoring/service-checks', route => {
      historyRequests++;
      return route.fulfill({json: {monitors: [monitor]}});
    });
    await page.addInitScript(() => localStorage.setItem('homenetmon-theme', 'dark'));
    await page.goto('/');
    const panel = page.getByRole('region', {name: 'Service checks'});
    const service = panel.locator('details').filter({hasText: 'Media <server>'});
    await expect(service.locator('summary')).toContainText('Responding');
    expect(historyRequests).toBe(0);
    await service.locator('summary').press('Enter');
    await expect(service).toContainText('HTTP 200 · 23 ms');
    await expect(service).toContainText('75% · 3/4 checks passed');
    await expect(service).toContainText('27 ms');
    await expect(service.getByRole('list', {name: 'Recent outages and recoveries'})).toContainText('HTTP request timed out');
    monitor.status = 'degraded';
    monitor.latest = {up: false, checked_at: current, detail: 'HTTP 503', response_ms: 17};
    await page.getByRole('button', {name: 'Reload data'}).click();
    await expect(service.locator('summary')).toContainText('Intermittent');
    await expect(service).toHaveAttribute('open', '');
    await expect(service).toContainText('75% · 3/4 checks passed');
    await expect(page.locator('#overview-issues')).toContainText('Media <server> is intermittent');
  });

  test('settings edit, validate, save, and discard named service checks', async ({ page }) => {
    const existing = {id: 'office', kind: 'dns', name: 'Office resolver', target: 'example.com', enabled: true};
    const saved = {dns_name: 'example.com', http_url: '', max_named_monitors: 6, monitors: [existing]};
    const writes = [];
    await page.route('**/api/monitoring/service-checks', route => {
      if (route.request().method() === 'PUT') {
        const body = route.request().postDataJSON();
        writes.push(body);
        if (body.monitors[1]?.target === 'http://198.51.100.10/') return route.fulfill({status: 400, json: {
          message: 'Use a private IPv4 address inside the configured home subnet.', details: {field: 'monitors.1.target'},
        }});
        saved.monitors = body.monitors.map(monitor => ({id: 'second', ...monitor}));
      }
      return route.fulfill({json: saved});
    });
    await page.setViewportSize({width: 390, height: 844});
    await page.addInitScript(() => localStorage.setItem('homenetmon-theme', 'light'));
    await page.goto('/settings#services');
    const first = page.getByRole('group', {name: 'Named check 1'});
    await expect(first.getByLabel('Name', {exact: true})).toHaveValue('Office resolver');
    await expect(first.getByLabel('DNS hostname')).toHaveValue('example.com');
    await page.getByRole('button', {name: 'Add check', exact: true}).click();
    const second = page.getByRole('group', {name: 'Named check 2'});
    const name = second.getByLabel('Name', {exact: true});
    await expect(name).toBeFocused();
    await name.fill('Media server');
    const target = second.getByLabel('LAN web URL');
    await target.fill('http://198.51.100.10/');
    await page.getByRole('button', {name: 'Save service checks'}).click();
    await expect(target).toHaveAttribute('aria-invalid', 'true');
    await target.fill('http://192.168.1.10/');
    await page.getByRole('button', {name: 'Save service checks'}).click();
    await expect(page.locator('#services-status')).toHaveText('Changes saved.');
    expect(writes.at(-1)).toEqual({monitors: [existing, {
      kind: 'http', name: 'Media server', target: 'http://192.168.1.10/', enabled: true,
    }]});
    await second.getByRole('button', {name: 'Remove check 2'}).click();
    await expect(second).toHaveCount(0);
    await page.getByRole('button', {name: 'Discard changes'}).click();
    await expect(name).toHaveValue('Media server');
    await expect(page.getByRole('button', {name: 'Save service checks'})).toBeDisabled();
    await expect.poll(() => page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(390);
  });

  test('Overview combines live service failures with the matching saved alert', async ({ page }) => {
    const stamp = new Date().toISOString();
    const media = {id: 'media', kind: 'http', name: 'Media server', target: 'http://192.168.1.10/',
      enabled: true, status: 'down', latest: {up: false, checked_at: stamp, detail: 'HTTP 503'}};
    let monitors = [media];
    const alerts = [
      {title: 'Service unavailable', message: 'Media server failed two checks', alert_type: 'service_check_down',
        alert_subtype: media.id, alert_id: 91, device_id: 7, device_name: 'Router', severity: 'warning',
        count: 1, recent_count: 3, first_at: stamp, last_at: stamp},
      {title: 'New open port', message: 'New local web service', alert_type: 'security_new_service',
        alert_subtype: media.id, alert_id: 92, device_id: 8, device_name: 'Office printer',
        count: 1, recent_count: 1, first_at: stamp, last_at: stamp},
    ];
    await page.route('**/api/monitoring/wan?hours=1', route => route.fulfill({json: {
      last_check: stamp, gateway: {up: true}, internet: {up: true}, service_checks: {monitors},
    }}));
    await page.route('**/api/monitoring/overview', route => route.fulfill({json: {
      as_of: stamp, issues: alerts, issue_count: alerts.length,
    }}));
    await page.goto('/');
    const issues = page.locator('#overview-issues');
    const failure = issues.getByRole('link', {name: 'Media server failed'});
    await expect(failure).toHaveCount(1);
    await expect(failure).toHaveAttribute('href', /alert_id=91/);
    await expect(issues.getByRole('listitem').filter({hasText: 'Media server failed'})).toContainText('3 reports in 7 days');
    await expect(issues).toContainText('Gateway reachable · HTTP 503');
    await expect(issues).not.toContainText('Service unavailable · Router');
    await expect(issues.getByRole('link', {name: 'New open port · Office printer'})).toHaveAttribute('href', /alert_id=92/);

    monitors = [{...media, enabled: false, status: 'disabled', latest: null}];
    await page.getByRole('button', {name: 'Reload data'}).click();
    await expect(issues.getByRole('link', {name: 'Media server · recorded outage'})).toHaveAttribute('href', /alert_id=91/);
    await expect(issues).toContainText('Current check: disabled.');
    await expect(failure).toHaveCount(0);
    monitors = [];
    await page.getByRole('button', {name: 'Reload data'}).click();
    await expect(issues.getByRole('link', {name: 'Recorded service outage', exact: true})).toHaveAttribute('href', /alert_id=91/);
    await expect(issues).toContainText('This check is no longer configured.');
    await expect(issues.getByRole('link', {name: 'New open port · Office printer'})).toHaveCount(1);
  });

  test('Overview separates DNS and web results and opens their settings', async ({ page }) => {
    const stamp = new Date().toISOString();
    const saved = {dns_name: 'example.com', http_url: 'http://192.168.1.10/', check_interval: 120,
      checks: {dns: {up: false, checked_at: stamp, detail: 'DNS query timed out'},
        http: {up: true, checked_at: stamp, detail: 'HTTP 200'}}};
    let submitted;
    await page.route('**/api/monitoring/wan?hours=1', route => route.fulfill({json: {
      last_check: stamp, gateway: {up: true}, internet: {up: true}, service_checks: saved,
    }}));
    await page.route('**/api/monitoring/service-checks', route => {
      if (route.request().method() === 'PUT') {
        submitted = route.request().postDataJSON();
        if (submitted.http_url) return route.fulfill({status: 400, json: {
          message: 'Use a private IPv4 address inside the configured home subnet.', details: {field: 'http_url'},
        }});
        Object.assign(saved, submitted);
      }
      return route.fulfill({json: saved});
    });

    await page.goto('/');
    const checks = page.getByRole('region', {name: 'Service checks'});
    await expect(checks.locator('summary').filter({hasText: 'DNS lookup'})).toContainText('Failed');
    await expect(checks.locator('summary').filter({hasText: 'Web service'})).toContainText('Responding');
    await expect(page.locator('#overview-issues')).toContainText('Gateway reachable · DNS query timed out');
    await page.getByRole('link', {name: 'DNS lookup failed'}).click();
    await expect(page).toHaveURL(/\/settings#services$/);
    const url = page.getByLabel('HTTP URL');
    await expect(url).toHaveValue(saved.http_url);
    await url.fill('http://198.51.100.10/');
    await page.getByRole('button', {name: 'Save service checks'}).click();
    await expect(url).toHaveAttribute('aria-invalid', 'true');
    await url.fill('');
    await page.getByRole('button', {name: 'Save service checks'}).click();
    await expect(page.locator('#services-status')).toHaveText('Changes saved.');
    expect(submitted).toEqual({http_url: ''});
  });

  test('device expectations save while keeping the measured device status', async ({ page }) => {
    const id = 2026;
    const device = {id, display_name: 'Lab device', custom_name: 'Lab device', device_type: 'computer',
      ip_address: '192.168.1.20', status: 'down', is_monitored: true, alerts_on_down: true, tags: [],
      critical_override: null, is_critical: false, may_sleep: false, maintenance_until: null,
      availability_expectation: 'expected_online'};
    const updates = [];
    await page.route(`**/api/devices/${id}`, route => {
      if (route.request().method() === 'PUT') {
        const update = route.request().postDataJSON();
        updates.push(update);
        Object.assign(device, update);
        device.is_critical = device.critical_override === true;
        device.availability_expectation = device.maintenance_until ? 'maintenance' : device.may_sleep ? 'may_sleep' : 'expected_online';
      }
      return route.fulfill({json: {success: true, device}});
    });

    await page.goto(`/device/${id}`);
    await expect(page.locator('#device-availability-expectation')).toHaveText('Expected online');
    await page.getByRole('button', {name: 'Edit', exact: true}).click();
    await page.getByLabel('Importance').selectOption('true');
    await page.getByLabel('May sleep').check();
    const deadline = await page.evaluate(() => {
      const date = new Date(Date.now() + 3600000);
      return new Date(date.getTime() - date.getTimezoneOffset() * 60000).toISOString().slice(0, 16);
    });
    await page.getByLabel('Maintenance until').fill(deadline);
    await page.getByRole('button', {name: 'Save Changes'}).click();
    await expect(page.locator('#device-availability-expectation')).toContainText('Essential · Maintenance until');
    await expect(page.locator('#device-status')).toContainText('Offline');
    expect(updates[0]).toMatchObject({critical_override: true, may_sleep: true, maintenance_until: expect.stringMatching(/Z$/)});

    await page.getByRole('button', {name: 'Edit', exact: true}).click();
    await page.getByLabel('Custom name').fill('New name');
    await page.getByRole('button', {name: 'Save Changes'}).click();
    await expect.poll(() => updates.length).toBe(2);
    expect(updates[1]).not.toHaveProperty('maintenance_until');
    await expect(page.locator('#editDeviceModal')).toBeHidden();

    await page.getByRole('button', {name: 'Edit', exact: true}).click();
    await page.getByLabel('Maintenance until').fill('');
    await page.getByRole('button', {name: 'Save Changes'}).click();
    await expect(page.locator('#device-availability-expectation')).toHaveText('Essential · May sleep');
    expect(updates[2]).toHaveProperty('maintenance_until', null);
  });
});

test.describe('Alerts page', () => {
  test('alert details show when a network notification covered the alert', async ({ page }) => {
    const alert = {
      id: 12, device_id: 42, device_name: 'Example router', alert_type: 'service_check_down',
      title: 'DNS check failed', message: 'The DNS query timed out', severity: 'warning',
      created_at: '2025-01-01T00:00:00Z', notification_status: 'grouped',
    };
    await page.route('**/api/monitoring/alerts?*', route => route.fulfill({json: {alerts: [alert]}}));
    await page.goto('/alerts?alert_id=12');
    await expect(page.getByText('Grouped with network alert', {exact: true})).toBeVisible();
    await expect(page.getByText('The DNS query timed out')).toBeVisible();
  });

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
  test('linked incident pins its window and offers the redacted support summary', async ({ page }) => {
    const through = new Date(Date.now() - 1000).toISOString();
    const started = new Date(Date.parse(through) - 120000).toISOString();
    const since = new Date(Date.parse(started) - 600000).toISOString();
    const summary = `Support summary\nUTC window: ${since} – ${through}\nPrimary 1.1.1.1 · Secondary 8.8.8.8\n2 paired checks\nLAN web: 3 passed\nDNS: 3 passed`;
    const requests = [];
    await page.addInitScript(() => {
      Object.defineProperty(navigator, 'clipboard', {configurable: true, value: {writeText: async value => {
        if (window['blockClipboard']) throw new Error('Clipboard unavailable');
        window['copiedSummary'] = value;
      }}});
    });
    await page.route('**/api/monitoring/incidents?*', route => {
      const params = new URL(route.request().url()).searchParams;
      const id = params.get('incident');
      requests.push(id || params.get('hours'));
      if (id === '99999') return route.fulfill({status: 404, json: {message: 'Alert unavailable'}});
      return route.fulfill({json: {
        since, through, incident_count: 0, incidents: [], support_summary: summary,
        incident: id ? {id: 91, type: 'wan_down', started_at: started, ended_at: null, status: 'ongoing'} : null,
        probes: {secondary: {samples: 2, misses: 1, loss_pct: 50, avg_response_ms: 14, peak_response_ms: 14}},
        targets: {external: ['1.1.1.1'], secondary: ['8.8.8.8']},
        corroboration: {both_missed: 1, both_missed_gateway_replied: 1, secondary_replied: 1, primary_misses_unchecked: 0},
      }});
    });
    await page.goto('/analytics?incident=91&hours=168#incidents');
    await expect(page.locator('#incident-selection')).toContainText('Internet alert · Started');
    await expect(page.locator('#incident-selection')).toContainText('Ongoing');
    await expect(page.locator('#incident-probes')).toContainText('Secondary external ping · 8.8.8.8');
    await expect(page.locator('#incident-corroboration')).toContainText('Both targets missed in 1 check');
    await expect(page.getByRole('link', {name: 'Download probe CSV'})).toHaveAttribute('href', /incidents\.csv\?incident=91&through=/);
    const copy = page.getByRole('button', {name: 'Copy support summary'});
    await copy.click();
    await expect(page.locator('#incident-copy-status')).toHaveText('Support summary copied.');
    expect(await page.evaluate(() => window['copiedSummary'])).toBe(summary);
    await page.evaluate(() => { window['blockClipboard'] = true; });
    await copy.click();
    const field = page.getByRole('textbox', {name: 'Support summary'});
    await expect(field).toHaveValue(summary);
    await expect(field).toBeFocused();
    expect(await field.evaluate(element => element['selectionEnd'] - element['selectionStart'])).toBe(summary.length);
    await page.reload();
    await expect(page.locator('#incident-selection')).toContainText('Ongoing');
    await page.getByRole('button', {name: 'Show rolling history'}).click();
    await expect(page).toHaveURL(/analytics\?hours=168#incidents$/);
    await expect(page.getByLabel('Time range')).toHaveValue('168');
    await expect(page.locator('#incident-selection')).toBeHidden();
    expect(requests).toEqual(['91', '91', '168']);

    await page.goto('/analytics?incident=99999#incidents');
    await expect(page.locator('#trends-status')).toContainText('This linked incident is unavailable.');
    await expect(page.getByRole('button', {name: 'Show rolling history'})).toBeVisible();
  });

  test('Incident timeline pairs probe evidence and downloads the selected UTC window', async ({ page }) => {
    await page.setViewportSize({width: 390, height: 844});
    await page.addInitScript(() => localStorage.setItem('homenetmon-theme', 'dark'));
    const through = new Date(Date.now() - 1000).toISOString();
    const earlier = new Date(Date.parse(through) - 120000).toISOString();
    const requestedHours = [];
    await page.route('**/api/monitoring/incidents?*', route => {
      const hours = new URL(route.request().url()).searchParams.get('hours');
      requestedHours.push(hours);
      return route.fulfill({json: {
        since: new Date(Date.parse(through) - Number(hours) * 3600000).toISOString(), through, incident_count: 1,
        probes: {external: {samples: 15, misses: 2, loss_pct: 13.33, avg_response_ms: 16.2, peak_response_ms: 18}},
        incidents: [{kind: 'external', name: '1.1.1.1', first: earlier, last: earlier, next_reply: through,
          misses: 2, companion_checks: 2, companion_replies: 2}],
      }});
    });
    await page.goto('/');
    await page.getByRole('link', {name: 'Incident timeline'}).click();
    await expect(page.getByRole('tab', {name: 'Incidents'})).toHaveAttribute('aria-selected', 'true');
    await expect(page.locator('#incident-probes')).toContainText('13.33%');
    await expect(page.locator('#incident-rows')).toContainText('Gateway replied in 2 of 2 paired checks');
    await page.getByLabel('Time range').selectOption('2160');
    const downloadLink = page.getByRole('link', {name: 'Download probe CSV'});
    await expect(downloadLink).toHaveAttribute('href', /incidents\.csv\?hours=720&through=/);
    expect(requestedHours).toEqual(['24', '720']);
    expect(await page.locator('body').evaluate(body => body.scrollWidth <= body.clientWidth + 1)).toBeTruthy();
    const [download] = await Promise.all([page.waitForEvent('download'), downloadLink.click()]);
    expect(download.suggestedFilename()).toMatch(/^homenetmon-connection-\d{4}-\d{2}-\d{2}\.csv$/);
  });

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

  test('Trends latency compares stored replies without filling sampling gaps or missed pings', async ({ page }) => {
    const through = new Date('2026-11-29T00:17:00.000Z');
    const requested = [];
    await page.addInitScript(() => localStorage.setItem('homenetmon-theme', 'dark'));
    await page.route('https://**', route => route.abort());
    await page.route('**/api/analytics/wan-latency?*', route => {
      const hours = Number(new URL(route.request().url()).searchParams.get('hours'));
      requested.push(hours);
      expect([24, 168]).toContain(hours);
      const since = new Date(Number(through) - hours * 3600000);
      const bucketMinutes = hours === 24 ? 15 : 60;
      const step = bucketMinutes * 60000;
      const first = Math.floor(Number(since) / step) * step;
      const count = hours * 60 / bucketMinutes + 1;
      const buckets = measurements => Array.from({length: count}, (_, index) => ({
        ...measurements[index - count + 4] || {samples: 0, misses: 0, median_ms: null, p95_ms: null, peak_ms: null},
        at: new Date(first + index * step).toISOString(),
      }));
      const gateway = [
        {samples: 2, misses: 0, median_ms: 2, p95_ms: 3, peak_ms: 3},
        null,
        {samples: 2, misses: 2, median_ms: null, p95_ms: null, peak_ms: null},
        {samples: 3, misses: 0, median_ms: 4, p95_ms: 9, peak_ms: 9},
      ];
      const external = hours === 168 ? [{samples: 1, misses: 1, median_ms: null, p95_ms: null, peak_ms: null}] :
        [{samples: 2, misses: 0, median_ms: 22, p95_ms: 41, peak_ms: 41}];
      return route.fulfill({json: {
        hours, since: since.toISOString(), through: through.toISOString(), bucket_minutes: bucketMinutes,
        gateway: {target: '192.168.1.1', excluded_samples: 2, buckets: buckets(gateway)},
        external: {target: '1.1.1.1', excluded_samples: 0, buckets: buckets(external)},
      }});
    });
    await page.goto('/analytics?hours=720#latency');
    await expect(page.getByRole('tab', {name: 'Latency'})).toHaveAttribute('aria-selected', 'true');
    await expect(page.locator('#trends-latency-window')).toContainText('60-minute buckets · Latency is limited to 7 days');
    await expect(page.locator('#trends-latency-gateway-coverage')).toContainText('7 checks · 2 missed · 3 of 169 buckets sampled.');
    await expect(page.locator('#trends-latency-gateway-coverage')).toContainText('2 checks for other targets excluded.');
    await expect(page.locator('#trends-latency-external-coverage')).toContainText('1 check · 1 missed');
    await expect(page.locator('#trends-latency-external-coverage')).toContainText('No replies to plot.');
    await expect(page.locator('#trends-latency-external-chart')).toBeHidden();
    await page.getByRole('tab', {name: 'Performance'}).click();
    await expect(page.getByLabel('Time range')).toHaveValue('720');
    await page.getByRole('tab', {name: 'Latency'}).click();
    await expect(page.locator('#trends-latency-window')).toContainText('60-minute buckets');
    await page.getByLabel('Time range').selectOption('24');
    await expect(page).toHaveURL(/hours=24#latency$/);
    await expect(page.locator('#trends-latency-window')).toContainText('15-minute buckets');
    await expect(page.locator('#trends-latency-window')).not.toContainText('limited');
    await expect(page.getByRole('heading', {name: 'Gateway · 192.168.1.1'})).toBeVisible();
    await expect(page.getByRole('heading', {name: 'Primary external · 1.1.1.1'})).toBeVisible();
    await expect(page.locator('#trends-latency-external-chart')).toBeVisible();
    const charts = await page.evaluate(() => ['gateway', 'external'].map(lane => {
      const chart = window['Chart'].getChart(`trends-latency-${lane}-chart`);
      return {labels: chart.data.labels, series: chart.data.datasets.map(series => series.data.slice(-4)),
        spans: chart.data.datasets.map(series => series.spanGaps), color: chart.options.scales.x.ticks.color,
        ticks: chart.options.scales.x.ticks.maxTicksLimit,
        recentChecks: chart.options.plugins.tooltip.callbacks.footer([{dataIndex: chart.data.labels.length - 1}])};
    }));
    expect(charts[0].labels).toEqual(charts[1].labels);
    expect(charts[0].series).toEqual([[2, null, null, 4], [3, null, null, 9]]);
    expect(charts[0].spans).toEqual([false, false]);
    expect(charts[0].ticks).toBe(7);
    expect(charts[0].recentChecks).toBe('3 checks · 0 missed');
    await page.getByText('Gateway measurements', {exact: true}).click();
    const table = page.getByRole('table', {name: 'Gateway latency measurements'});
    await expect(table.getByText('No samples').first()).toBeVisible();
    await expect(table.getByRole('row').last()).toContainText('4 ms');
    await expect(table.getByRole('row').last()).toContainText('9 ms');
    await page.setViewportSize({width: 390, height: 844});
    await page.getByRole('button', {name: 'Dark mode'}).click();
    await expect(page.locator('html')).toHaveAttribute('data-bs-theme', 'light');
    await expect.poll(() => page.evaluate(() => window['Chart'].getChart('trends-latency-gateway-chart').options.scales.x.ticks.color))
      .not.toBe(charts[0].color);
    expect(await page.locator('body').evaluate(body => body.scrollWidth <= body.clientWidth + 1)).toBeTruthy();
    expect(requested).toEqual([168, 24]);
  });

  test('Trends separates observed Gateway reachability and optional raw WAN data', async ({ page }) => {
    const checkedAt = new Date().toISOString();
    let telemetry = {state: 'unavailable'};
    await page.route('**/api/analytics/gateway-telemetry?*', route => route.fulfill({json: {
      gateway: '192.168.1.1',
      observed: {state: 'reachable', checked_at: checkedAt, successful_checks: 42, checks: 43, avg_rtt_ms: 0.7},
      telemetry,
    }}));
    await page.goto('/analytics#bandwidth');
    await expect(page.locator('#trends-gateway-observed')).toContainText('42 of 43 checks replied');
    await expect(page.locator('#trends-gateway-reported')).toContainText('UPnP WAN telemetry is unavailable');
    await expect(page.locator('#trends-gateway-fields')).toBeHidden();
    await expect(page.getByRole('heading', {name: 'Host interface throughput'})).toBeVisible();

    telemetry = {state: 'partial', source: 'UPnP IGD WANCommonInterfaceConfig:1', checked_at: checkedAt,
      physical_link: 'Up', max_downstream_bps: 100000000, rx_bytes: 0, tx_bytes: null};
    await page.getByRole('button', {name: 'Reload data'}).click();
    await expect(page.locator('#trends-gateway-reported')).toContainText('Some router-reported values are unavailable');
    await expect(page.locator('#trends-gateway-link')).toHaveText('Up');
    await expect(page.locator('#trends-gateway-max-down')).toHaveText('100 Mbps');
    await expect(page.locator('#trends-gateway-rx')).toHaveText('0 bytes');
    await expect(page.locator('#trends-gateway-tx')).toHaveText('—');
    await expect(page.locator('#trends-gateway-counter-note')).toBeVisible();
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

test('device Ping history keeps buckets and CSV in the selected range through late replies', async ({ page }) => {
  const id = 2027;
  const through = '2026-11-30T12:07:00.000Z';
  const saved = {
    24: {samples: 4, misses: 2, median_ms: 0.46, p95_ms: 0.66, peak_ms: 0.68},
    168: {samples: 7, misses: 4, median_ms: 2.5, p95_ms: 4.5, peak_ms: 4.5},
    720: {samples: 12, misses: 12, median_ms: null, p95_ms: null, peak_ms: null},
  };
  const missed = count => ({samples: count, misses: count, median_ms: null, p95_ms: null, peak_ms: null});
  const reply = (ms, count = 1) => ({samples: count, misses: 0, median_ms: ms, p95_ms: ms, peak_ms: ms});
  const sampledBuckets = {
    24: [reply(0.24), missed(0), missed(2), reply(0.68)],
    168: [reply(2.5, 2), missed(0), missed(4), reply(4.5)],
    720: [missed(12)],
  };
  function pingHistory(hours, end = through) {
    const bucketMinutes = {24: 15, 168: 60, 720: 360}[hours];
    const step = bucketMinutes * 60000;
    const since = Date.parse(end) - hours * 3600000;
    const first = Math.floor(since / step) * step;
    const count = Math.floor(Date.parse(end) / step) - Math.floor(since / step) + 1;
    const data = sampledBuckets[hours];
    return {hours, bucket_minutes: bucketMinutes, since: new Date(since).toISOString(), through: end,
      summary: saved[hours], buckets: Array.from({length: count}, (_, index) => ({
        at: new Date(first + index * step).toISOString(), ...(data[index - count + data.length] || missed(0)),
      })),
    };
  }

  let seenLate, releaseLate, doneLate;
  const lateSeen = new Promise(resolve => { seenLate = resolve; });
  const lateRelease = new Promise(resolve => { releaseLate = resolve; });
  const lateDone = new Promise(resolve => { doneLate = resolve; });
  const requested = [];
  await page.route(`**/api/devices/${id}`, route => route.fulfill({json: {success: true, device: {
    id, display_name: 'Lab switch', ip_address: '192.168.1.21', status: 'up', is_monitored: true, tags: [],
  }}}));
  await page.route(`**/api/performance/device/${id}/ping-history?*`, async route => {
    const hours = Number(new URL(route.request().url()).searchParams.get('hours'));
    requested.push(hours);
    if (hours === 168 && requested.filter(value => value === 168).length === 1) {
      seenLate();
      await lateRelease;
      const stale = pingHistory(168, '2026-11-30T12:01:00.000Z');
      // A cancelled request and a completed stale response are both safe outcomes.
      await route.fulfill({json: {...stale, summary: {...stale.summary, samples: 99}}}).catch(() => {});
      doneLate();
      return;
    }
    await route.fulfill({json: pingHistory(hours)});
  });
  await page.route(url => url.pathname === `/api/performance/device/${id}`, route => route.fulfill({json: {
    latest: {health_score: 82, grade: 'B', status: 'good'},
  }}));
  const csvPath = `/api/devices/${id}/history.csv`;
  await page.route(`**${csvPath}?*`, route => {
    const query = new URL(route.request().url()).searchParams;
    expect([query.get('hours'), query.get('through')]).toEqual(['720', through]);
    return route.fulfill({body: 'timestamp_utc,response_ms\n', headers: {
      'Content-Type': 'text/csv', 'Content-Disposition': 'attachment; filename="ping-history.csv"',
    }});
  });

  await page.goto(`/device/${id}`);
  const range = page.locator('#ping-history-range');
  const summary = page.locator('#ping-history-summary');
  const csv = page.locator('#ping-history-csv');
  const availability = page.locator('#ping-history-availability');
  const collector = page.locator('#device-performance-evidence');
  const expectCsvWindow = hours => expect.poll(async () => {
    const href = await csv.getAttribute('href');
    if (!href) return null;
    const url = new URL(href, page.url());
    return [url.pathname, url.searchParams.get('hours'), url.searchParams.get('through')];
  }).toEqual([csvPath, String(hours), through]);
  await expect(range).toHaveValue('24');
  await expect(summary).toContainText('2 of 4 checks replied');
  await expect(page.locator('#ping-history-median')).toHaveText('0.46 ms');
  await expectCsvWindow(24);

  const series = await page.evaluate(() => {
    const chart = window['Chart'].getChart('ping-history-chart');
    const median = chart.data.datasets[0];
    const isolated = chart.getDatasetMeta(0).data.at(-4);
    const cells = Array.from(document.querySelectorAll('#ping-history-availability [data-state]'));
    const canvasLeft = chart.canvas.getBoundingClientRect().left;
    const alignment = [0, cells.length - 4, cells.length - 1].map(index => {
      const cell = cells[index].getBoundingClientRect();
      return Math.abs(cell.left + cell.width / 2 - (canvasLeft + chart.scales.x.getPixelForValue(index)));
    });
    return {points: median.data.slice(-4), labels: chart.data.labels.length,
      spansGaps: median.spanGaps ?? chart.options.spanGaps,
      visibleIsolatedPoint: !isolated.skip && isolated.options.radius > 0, alignment};
  });
  expect(series.points).toEqual([0.24, null, null, 0.68]);
  expect(series.spansGaps).toBe(false);
  expect(series.visibleIsolatedPoint).toBeTruthy();
  expect(Math.max(...series.alignment)).toBeLessThanOrEqual(2);
  expect(series.labels).toBe(pingHistory(24).buckets.length);
  await expect(availability.locator('[data-state]')).toHaveCount(series.labels);
  const states = await availability.locator('[data-state]').evaluateAll(cells => cells.slice(-4).map(cell => cell.dataset.state));
  expect(states).toEqual(['reply', 'gap', 'missed', 'reply']);
  await page.locator('#ping-history-measurements summary').click();
  const measures = page.getByRole('table', {name: 'Ping measurements by UTC time bucket'});
  const rows = measures.locator('tbody tr');
  await expect(rows.nth(series.labels - 3).getByRole('cell')).toHaveText(['0', '0', '—', '—', '—']);
  await expect(rows.nth(series.labels - 2).getByRole('cell')).toHaveText(['0', '2', '—', '—', '—']);
  await expect(measures.getByText('0.24 ms').first()).toBeVisible();

  await range.selectOption('168');
  await lateSeen;
  await range.selectOption('720');
  await expect(summary).toContainText('0 of 12 checks replied');
  await expect(page.getByText('No timed replies in this window.')).toBeVisible();
  await expect(page.locator('#ping-history-chart')).toBeHidden();
  await expectCsvWindow(720);
  const downloaded = page.waitForEvent('download');
  await csv.click();
  expect((await downloaded).suggestedFilename()).toBe('ping-history.csv');

  await range.selectOption('168');
  await expect(summary).toContainText('3 of 7 checks replied');
  await expectCsvWindow(168);
  releaseLate();
  await lateDone;
  await page.evaluate(() => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve))));
  await expect(summary).toContainText('3 of 7 checks replied');
  await expectCsvWindow(168);
  expect(requested).toEqual([24, 168, 720, 168]);

  await expect(collector).toHaveJSProperty('open', false);
  await collector.locator('summary').click();
  await expect(collector).toContainText('82');
});

test.describe('2.9.0 UI fixes', () => {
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
