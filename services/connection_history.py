"""Chronological evidence from the checks HomeNetMon actually recorded."""

import csv
import io
from dataclasses import dataclass
from datetime import datetime, timedelta
from heapq import merge, nlargest
from ipaddress import ip_address

from models import ServiceCheckSample, ServiceCheckTarget, WanCheck
from monitoring.service_checks import CHECK_INTERVAL

TIMELINE_LIMIT = 100
PROBE_LABELS = {'gateway': 'Gateway ping', 'external': 'Primary external ping', 'secondary': 'Second external ping',
                'dns': 'DNS checks', 'http': 'LAN web checks'}


@dataclass(frozen=True, slots=True)
class Observation:
    at: datetime
    kind: str
    key: str | int
    name: str
    up: bool
    response_ms: float | None
    companion_up: bool | None = None
    transition: str | None = None
    confirmed: bool = False
    second_up: bool | None = None


def _wan_observations(since, through):
    query = WanCheck.query.filter(WanCheck.timestamp.between(since, through))
    for row in query.order_by(WanCheck.timestamp, WanCheck.id).yield_per(512):
        gateway_up = row.gateway_up if row.gateway_ip else None
        if row.gateway_ip:
            external_reply = row.internet_up or row.secondary_up is True
            yield Observation(row.timestamp, 'gateway', row.gateway_ip, row.gateway_ip, row.gateway_up,
                              row.gateway_rtt_ms, external_reply if row.target else None)
        if row.target:
            yield Observation(row.timestamp, 'external', row.target, row.target, row.internet_up,
                              row.target_rtt_ms, gateway_up, second_up=row.secondary_up)
        if row.secondary_target and row.secondary_up is not None:
            yield Observation(row.timestamp, 'secondary', row.secondary_target, row.secondary_target, row.secondary_up,
                              row.secondary_rtt_ms, gateway_up)


def _service_observations(since, through):
    s, t = ServiceCheckSample, ServiceCheckTarget
    query = (s.query.join(t, t.id == s.target_id).filter(s.timestamp.between(since, through))
             .with_entities(s.timestamp, s.target_id, t.kind, t.name, s.up, s.response_ms,
                            s.transition, s.consecutive_failures))
    for at, target, kind, name, up, response_ms, transition, failures in query.order_by(s.timestamp, s.id).yield_per(512):
        yield Observation(at, kind, target, name, up, response_ms,
                          transition=transition, confirmed=not up and failures >= 2)


def _observations(since, through):
    return merge(_wan_observations(since, through), _service_observations(since, through), key=lambda row: row.at)


def _iso(value):
    return value.isoformat() + 'Z' if value is not None else None


def _gap(kind):
    # Historical WAN rows lack their configured cadence. Keep a conservative three-minute gap.
    return timedelta(seconds=3 * CHECK_INTERVAL if kind in ('dns', 'http') else 180)


def _episodes(rows, counts):
    open_episodes = {}
    for row in rows:
        metrics = counts[row.kind]
        metrics['samples'] += 1
        metrics['misses'] += not row.up
        if row.up and row.response_ms is not None:
            metrics['timed'] += 1
            metrics['total_ms'] += row.response_ms
            metrics['peak_ms'] = max(metrics['peak_ms'], row.response_ms)

        key = row.kind, row.key
        current = open_episodes.get(key)
        if current and row.at - current['last'] > _gap(row.kind):
            yield open_episodes.pop(key)
            current = None
        if row.up:
            if current:
                current['next_reply'] = row.at
                yield open_episodes.pop(key)
            continue
        if current is None:
            current = open_episodes[key] = {
                'kind': row.kind, 'name': row.name, 'first': row.at, 'last': row.at, 'next_reply': None,
                'misses': 0, 'companion_checks': 0, 'companion_replies': 0, 'confirmed': False,
            }
        current['last'] = row.at
        current['misses'] += 1
        current['companion_checks'] += row.companion_up is not None
        current['companion_replies'] += row.companion_up is True
        current['confirmed'] |= row.confirmed
    yield from open_episodes.values()


def _public_targets(names):
    targets = []
    for name in sorted(names):
        try:
            address = ip_address(name)
        except ValueError:
            continue
        if address.is_global and not address.is_multicast:
            targets.append(str(address))
    return targets


def connection_history(since, through, incident=None):
    counts = {kind: {'samples': 0, 'misses': 0, 'timed': 0, 'total_ms': 0.0, 'peak_ms': 0.0} for kind in PROBE_LABELS}
    targets = {'external': set(), 'secondary': set()}
    corroboration = {'both_missed': 0, 'both_missed_gateway_replied': 0, 'secondary_replied': 0,
                     'primary_misses_unchecked': 0}
    previous_primary = None
    primary_gaps = 0
    total = 0

    def observations():
        nonlocal previous_primary, primary_gaps
        for row in _observations(since, through):
            if row.kind in targets:
                targets[row.kind].add(row.name)
            if row.kind == 'external':
                if previous_primary and row.at - previous_primary > _gap(row.kind):
                    primary_gaps += 1
                previous_primary = row.at
                if not row.up:
                    if row.second_up is False:
                        corroboration['both_missed'] += 1
                        corroboration['both_missed_gateway_replied'] += row.companion_up is True
                    elif row.second_up is True:
                        corroboration['secondary_replied'] += 1
                    else:
                        corroboration['primary_misses_unchecked'] += 1
            yield row

    def timeline():
        nonlocal total
        for episode in _episodes(observations(), counts):
            total += 1
            yield episode

    episodes = nlargest(TIMELINE_LIMIT, timeline(), key=lambda episode: episode['last'])
    report = {
        'since': _iso(since), 'through': _iso(through), 'incident_count': total,
        'incident': incident, 'primary_gaps': primary_gaps, 'corroboration': corroboration,
        'targets': {kind: _public_targets(names) for kind, names in targets.items()},
        'probes': {kind: {
            'samples': m['samples'], 'misses': m['misses'],
            'loss_pct': round(100 * m['misses'] / m['samples'], 2) if m['samples'] else None,
            'avg_response_ms': round(m['total_ms'] / m['timed'], 2) if m['timed'] else None,
            'peak_response_ms': round(m['peak_ms'], 2) if m['timed'] else None,
        } for kind, m in counts.items()},
        'incidents': [{key: _iso(value) if key in ('first', 'last', 'next_reply') else value
                       for key, value in episode.items()} for episode in episodes],
    }
    report['support_summary'] = _support_summary(report)
    return report


def _support_summary(report):
    lines = ['HomeNetMon connection evidence (UTC)']
    incident = report['incident']
    if incident:
        signal = 'Gateway' if incident['type'] == 'gateway_down' else 'External connection'
        lines.append(f"{signal} alert #{incident['id']} opened {incident['started_at']}")
        lines.append(f"Alert resolved {incident['ended_at']}" if incident['ended_at'] else 'No resolution time recorded')
    lines.append(f"Window {report['since']} to {report['through']}")
    for kind, label in PROBE_LABELS.items():
        stats = report['probes'][kind]
        if not stats['samples']:
            lines.append(f'{label}: no recorded samples')
            continue
        targets = ', '.join(report['targets'].get(kind, ()))
        if targets:
            label += f' ({targets})'
        timing = (f"; {stats['avg_response_ms']} ms average, {stats['peak_response_ms']} ms slowest successful response"
                  if stats['avg_response_ms'] is not None else '')
        lines.append(f"{label}: {stats['misses']} of {stats['samples']} missed{timing}")
    checks = report['corroboration']
    lines.append(f"Checks with both external targets missed — {checks['both_missed']} "
                 f"({checks['both_missed_gateway_replied']} with a gateway reply). "
                 f"The second target replied after {checks['secondary_replied']} primary misses. "
                 f"No second result was recorded for {checks['primary_misses_unchecked']} primary misses.")
    lines.append(f"Primary sample gaps longer than three minutes: {report['primary_gaps']}.")
    return '\n'.join(lines)


def connection_history_csv(since, through):
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(['timestamp_utc', 'probe', 'name_or_ping_target', 'result', 'response_ms',
                     'companion_ping_result', 'service_transition'])
    for row in _observations(since, through):
        name = row.name
        if name.lstrip().startswith(('=', '+', '-', '@')) or name.startswith(('\t', '\r', '\n')):
            name = "'" + name
        companion = '' if row.companion_up is None else 'reply' if row.companion_up else 'missed'
        writer.writerow([_iso(row.at), row.kind, name, 'reply' if row.up else 'missed', row.response_ms,
                         companion, row.transition or ''])
    return output.getvalue()
