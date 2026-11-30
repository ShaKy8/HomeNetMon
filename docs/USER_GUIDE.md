# User Guide

Open `http://<server>:5000` on your LAN. There is no login. The navigation shows the active alert
count, and the header indicates whether live updates are connected.

## Overview (`/`)

- Internet, gateway, critical devices and monitor health are shown independently. **Needs attention** shows
  severity, age, observations, and repeat counts for the most urgent issues. Open the issue to see the matching
  alerts or use **Latest alert** to open the exact record. **Reload data** refreshes the view without a probe.
- **Since your last check** summarizes reported problems, confirmed recoveries, newly discovered devices, and
  IP address changes on critical devices. The first view covers the past day. **Mark checked** saves the
  review time in this browser. The review window covers at most 30 days.
- During connectivity issues, Overview shows gateway, external ping, and DNS evidence together. A second
  external destination is checked after the primary misses. A reply from either target shows external reachability.
  Use **Incident evidence** on a recorded network alert to open its time window. Nearby device alerts give context.
- **Connection quality** shows median reply time and missed checks over the last 30 minutes next to the previous
  seven days for the same targets. Gateway and primary external results have separate sample counts. A warning
  needs a sustained change across both halves of the recent window. New slowdown warnings use the configured
  notification channels and quiet hours. Alerts records the warning until the measured quality recovers or the
  connection enters a confirmed outage.
- **Services** shows the latest results for DNS and LAN web checks. Expand a check to see 24-hour availability,
  response time, and saved outage and recovery timestamps. **Service checks** in Settings manages these targets.
- **Incident timeline** opens the gateway, external ping, DNS, and web check history in Trends.
- **Discover devices** shows the server phase and elapsed time. The last successful result stays visible
  during another run and after a service restart. A sweep failure can still produce partial results from
  the neighbor table. Printers and configured exclusions are omitted from active discovery probes.
- **Recent discovery runs** shows the last five recorded outcomes and phase timings for the latest run.
  The duration range appears after three successful runs on the configured subnet and uses up to ten
  recent successes. History is kept for 90 days. The latest success stays available even after 90 days.

## Devices (`/devices`)

- Search the inventory by name, address, status, tag or note. Choose all, monitored, unmonitored, or
  unmonitored devices last seen before your configured threshold. Filter by status, type and group.
  Switch between table and grid. Device names link to their detail pages.
- **Needs review** shows unnamed or untyped devices and offers inline edits and reclassification.
  **Add device** registers a host discovery cannot see. **Ping all** probes monitored devices.
- **Advanced** has CSV export, bulk monitoring changes for matching devices, presets that affect
  the whole inventory, and reclassification. Monitoring changes preview the number of affected
  devices before applying.
- Shortcuts: `/` focuses device search, `Ctrl+R` reloads the current overview or inventory,
  `Ctrl+N` starts discovery from Overview, and `Esc` clears global search.

## Device detail (`/device/<id>`)

- The header shows the latest known state, identity and last seen. **Recent activity** combines alerts
  with IP address changes and links to exact alerts. Expand **Device information** for MAC, tags,
  room, mDNS services, notes and other inventory fields.
- **Ping history** uses one range from one hour through 30 days. Its summary and chart show the median and
  95th percentile of successful replies. The aligned check strip distinguishes replies, misses, and periods
  with no checks. Expand the measurements for exact counts and times or download the selected window as CSV.
  The device's current status uses the latest recorded presence, including confirmed neighbor-table evidence.
- Expand **Collector health** to see the latest measured health score and when it was calculated.
- **Device Control** offers Ping, Wake on LAN, Port scan, Discover info and Traceroute. Results stay
  on the page until the next action or navigation. **Edit** holds device metadata, monitoring and
  the alert-when-down preference. Delete is in **More**.
- **Edit** also sets **Importance**, **May sleep**, and **Maintenance until**. Automatic importance
  uses the device's type and identity. An essential device expected online contributes to the critical
  device count. Sleep or active maintenance pauses availability and ping-performance alerts for that
  device while checks continue. Maintenance starts immediately and expires within seven days.
- Open ports observed by the security scanner appear below the charts.

## Alerts (`/alerts`)

- The inbox starts with unresolved alerts across all time. Filter by severity, status, time or search
  text. Filters are kept when opening a device and returning. A linked alert opens the exact record.
- Acknowledge or resolve individual alerts. **Bulk actions** contains page selection and actions for
  selected alerts or the current filters. Global bulk deletion explains its scope, and deleting all
  alerts requires typing a confirmation.
- **Quiet hours & rules** suppresses alerts by device, type, severity and daily window. Global
  notification policy lives in Settings.
- **Notification log** lists the last seven days of delivery attempts, including delivery errors
  and links to devices. Related DNS timeouts or gateway device alerts can be grouped with a delivered network
  notification. Their individual records remain in Alerts.

## Trends (`/analytics`)

Choose 24 hours, 7 days, 30 days or 90 days. The selected window is kept across trend views.
Network health, ping coverage, device rankings and host-interface throughput label the evidence and
effective window. The bandwidth view uses at most seven days of telemetry and reports traffic on
the HomeNetMon host's interfaces.

- **Latency** shows typical and slowest replies for the gateway and primary external target. Choose 24 hours for
  15-minute buckets or seven days for hourly buckets. Longer selections show the most recent seven days.
  Each plot uses its own scale. Expand the measurements to
  see reply percentiles, missed checks, and sample counts. Gaps mark buckets without timed replies. If a target
  changed, its plot follows the latest observed address in the selected window.
- **Host bandwidth** also shows recorded gateway reachability. Compatible gateways can report physical WAN link
  properties and aggregate byte counters through read-only UPnP. To enable that source, set `GATEWAY_UPNP_IGD_IP`
  to the current private gateway address in the server environment and restart the app. A gateway with no supported
  response still shows ping evidence. The counters are 32-bit snapshots that can wrap or reset. Per-device use and
  physical port mapping require a source that reports them.
- **Incidents** combines the failed probes in time order. It shows the first and last miss, the next adjacent reply
  when available, and how many paired gateway or external probes replied. The window covers a maximum of 30 days.
  **Copy support summary** gives you UTC times, sample counts, and gaps without including private addresses,
  service names, or URLs. **Download probe CSV** includes the window's recorded samples in UTC.

## Network map (`/network-map`)

A gateway-and-device-group view with labeled inferred relationships. Search or filter the device list
and map together. Select a device for evidence and a link to its detail page. The relationship map
also offers layout, zoom and ping controls.

## Security (`/security`)

Start with the latest scan's coverage and age. The page distinguishes device observations, open
ports and findings, including records from the baseline. Review findings in Alerts or inspect the
related device. **Run scan** and **Stop** control the security sweep. Scanner settings and the severity
breakdown are available below coverage.

## Settings (`/settings`)

- **Monitoring** covers range, check cadence, internet checks and retention.
- **Service checks** has a starting DNS check and an optional LAN web check. Add up to six named checks and disable
  them individually. DNS checks use the system resolver. A web check uses a literal IPv4 address inside the monitored
  LAN and passes on an HTTP 2xx response. Two consecutive failures confirm an outage, and a later success records
  recovery. Configured notification channels and quiet hours apply to both events.
- **Notifications** covers thresholds, event policy, quiet hours, and push, email, webhook and Discord
  channels. The test buttons say whether they use saved settings or a draft URL.
- **Appearance** controls the overview title. Each settings group shows pending changes and lets you
  save or discard them independently.
- **Maintenance** holds saved configuration history and rollback, service restart where supported,
  and the confirmed ping-history reset.

## System (`/about`)

Service and thread health, outside watchdog, retention, host statistics, Tailscale remote access, and
build and project information.

## Alert types

| Type | Meaning | Resolves when |
|---|---|---|
| Device offline | No answer for the configured threshold; only for devices whose **Alert when down** is on (phones, Apple devices and unknown hosts are off by default) | The device answers again |
| Device back online | Recovery notice, one per down alert; recorded but not pushed unless enabled | Informational |
| High latency | Response time above threshold | Latency normal for 5 minutes |
| New device discovered | Unknown host joined the network | After 24 hours |
| Performance … | Health score below threshold | Score recovers, or no data for a day |
| New open port / Suspicious port open | Security scanner findings | The port closes |
| Internet down / Gateway unreachable | Internet check failed repeatedly | Connectivity returns (with an "Internet restored" notice) |
| Service check failed | A DNS or LAN web check failed twice in a row | A successful check records recovery, or the monitor is disabled, removed, or retargeted |
| Service check recovered | A successful check ended a confirmed service outage | Informational |

Other alerts still open after `alert_max_open_days` (30 by default) are resolved as stale.
