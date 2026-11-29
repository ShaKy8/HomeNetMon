"""Chronological evidence from the checks HomeNetMon actually recorded."""

import csv
import io
from dataclasses import dataclass
from datetime import datetime, timedelta
from heapq import merge, nlargest

from models import ServiceCheckSample, ServiceCheckTarget, WanCheck
from monitoring.service_checks import CHECK_INTERVAL

TIMELINE_LIMIT = 100
KINDS = ('gateway', 'external', 'dns', 'http')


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


def _wan_observations(since, through):
    query = WanCheck.query.filter(WanCheck.timestamp.between(since, through))
    for row in query.order_by(WanCheck.timestamp, WanCheck.id).yield_per(512):
        if row.gateway_ip:
            yield Observation(row.timestamp, 'gateway', row.gateway_ip, row.gateway_ip, row.gateway_up,
                              row.gateway_rtt_ms, row.internet_up if row.target else None)
        if row.target:
            yield Observation(row.timestamp, 'external', row.target, row.target, row.internet_up,
                              row.target_rtt_ms, row.gateway_up if row.gateway_ip else None)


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
    return timedelta(seconds=180 if kind in ('gateway', 'external') else 3 * CHECK_INTERVAL)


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


def connection_history(since, through):
    counts = {kind: {'samples': 0, 'misses': 0, 'timed': 0, 'total_ms': 0.0, 'peak_ms': 0.0} for kind in KINDS}
    total = 0

    def timeline():
        nonlocal total
        for episode in _episodes(_observations(since, through), counts):
            total += 1
            yield episode

    episodes = nlargest(TIMELINE_LIMIT, timeline(), key=lambda episode: episode['last'])
    return {
        'since': _iso(since), 'through': _iso(through), 'incident_count': total,
        'probes': {kind: {
            'samples': m['samples'], 'misses': m['misses'],
            'loss_pct': round(100 * m['misses'] / m['samples'], 2) if m['samples'] else None,
            'avg_response_ms': round(m['total_ms'] / m['timed'], 2) if m['timed'] else None,
            'peak_response_ms': round(m['peak_ms'], 2) if m['timed'] else None,
        } for kind, m in counts.items()},
        'incidents': [{key: _iso(value) if key in ('first', 'last', 'next_reply') else value
                       for key, value in episode.items()} for episode in episodes],
    }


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
