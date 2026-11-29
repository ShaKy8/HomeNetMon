"""Compare recent WAN probe quality with each target's own recorded history."""

from dataclasses import dataclass, field
from datetime import datetime, timedelta
from math import isfinite
from statistics import median

RECENT_MINUTES = 30
BASELINE_DAYS = 7
HISTORY_WINDOW = timedelta(days=BASELINE_DAYS, minutes=RECENT_MINUTES)
HALF_WINDOW = timedelta(minutes=RECENT_MINUTES // 2)
MIN_BASELINE_SAMPLES = 60
MIN_BASELINE_TIMED = 40
MIN_BASELINE_SPAN = timedelta(hours=12)
MIN_HALF_SPAN = timedelta(minutes=7)
MIN_HALF_TIMED = 3
LATENCY_MULTIPLIER = 2
GATEWAY_MIN_INCREASE_MS = 3.0
EXTERNAL_MIN_INCREASE_MS = 15.0
MIN_HALF_MISSES = 2
MIN_HALF_MISS_RATE = 0.25
MIN_MISS_RATE_INCREASE = 0.15


@dataclass(slots=True)
class _Window:
    samples: int = 0
    misses: int = 0
    rtts: list[float] = field(default_factory=list)
    first_at: datetime | None = None
    last_at: datetime | None = None

    def add(self, at, up, rtt):
        self.samples += 1
        self.first_at = self.first_at or at
        self.last_at = at
        if not up:
            self.misses += 1
        elif rtt is not None and rtt >= 0 and isfinite(rtt):
            self.rtts.append(rtt)

    @property
    def span(self):
        return self.last_at - self.first_at if self.first_at is not None else timedelta(0)

    @property
    def miss_rate(self):
        return self.misses / self.samples if self.samples else 0

    def summary(self):
        return _summary(self.samples, self.misses, self.rtts)


def _summary(samples, misses, rtts):
    return {'samples': samples, 'misses': misses, 'median_ms': round(median(rtts), 2) if rtts else None}


def _iso(at):
    return at.isoformat() + 'Z' if at is not None else None


def _stale_after(interval):
    return max(180, 3 * interval)


def _snapshot(at, interval, gateway, external):
    return {'evaluated_at': _iso(at), 'recent_minutes': RECENT_MINUTES, 'baseline_days': BASELINE_DAYS,
            'stale_after_s': _stale_after(interval), 'gateway': gateway, 'external': external}


def _empty_signal(target):
    return {'target': target, 'state': 'unknown', 'reasons': [], 'last_sample_at': None,
            'recent': _summary(0, 0, []), 'baseline': _summary(0, 0, [])}


def empty_quality(check_interval=60, *, gateway_ip=None, primary_target=None):
    return _snapshot(None, check_interval, _empty_signal(gateway_ip), _empty_signal(primary_target))


def _signal(target, baseline, halves, latest, as_of, interval, min_increase):
    data = _empty_signal(target)
    first, second = halves
    data['recent'] = _summary(first.samples + second.samples, first.misses + second.misses, first.rtts + second.rtts)
    data['baseline'] = baseline.summary()
    if latest is None:
        return data

    at, reachable = latest
    data['last_sample_at'] = _iso(at)
    if as_of - at > timedelta(seconds=_stale_after(interval)):
        data['state'] = 'stale'
    elif reachable is False:
        data['state'] = 'unreachable'
    elif reachable is not True:
        data['state'] = 'unknown'
    else:
        minimum_half_samples = max(3, min(5, int(HALF_WINDOW.total_seconds() / interval / 2)))
        if (baseline.samples < MIN_BASELINE_SAMPLES or baseline.span < MIN_BASELINE_SPAN
                or any(window.samples < minimum_half_samples or window.span < MIN_HALF_SPAN for window in halves)):
            data['state'] = 'insufficient'
            return data

        timings_ready = len(baseline.rtts) >= MIN_BASELINE_TIMED and all(
            len(window.rtts) >= MIN_HALF_TIMED for window in halves
        )
        if timings_ready:
            typical = median(baseline.rtts)
            slow_at = max(typical * LATENCY_MULTIPLIER, typical + min_increase)
            if all(median(window.rtts) >= slow_at for window in halves):
                data['reasons'].append('latency')
        loss_at = max(MIN_HALF_MISS_RATE, baseline.miss_rate + MIN_MISS_RATE_INCREASE)
        if all(window.misses >= MIN_HALF_MISSES and window.miss_rate >= loss_at for window in halves):
            data['reasons'].append('misses')
        data['state'] = 'degraded' if data['reasons'] else 'normal' if timings_ready else 'insufficient'
    return data


def evaluate_quality(rows, *, as_of, gateway_ip, primary_target, check_interval=60):
    """Consume chronological WanCheck-shaped records once using naive UTC times.

    The baseline excludes the most recent 30 minutes. A target change restarts
    the recent evidence for that target independently of the other probe.
    """
    targets = (gateway_ip, primary_target)
    baselines = (_Window(), _Window())
    halves = [(_Window(), _Window()), (_Window(), _Window())]
    latest = [None, None]
    baseline_start = as_of - HISTORY_WINDOW
    recent_start = as_of - 2 * HALF_WINDOW
    midpoint = as_of - HALF_WINDOW
    for row in rows:
        at = row.timestamp
        if at < baseline_start:
            continue
        if at > as_of:
            break
        observations = ((row.gateway_ip, row.gateway_up, row.gateway_rtt_ms, row.gateway_up),
                        (row.target, row.internet_up, row.target_rtt_ms, True if row.internet_up else row.secondary_up))
        for index, (target, up, rtt, reachable) in enumerate(observations):
            if not targets[index]:
                continue
            if target != targets[index]:
                latest[index] = None
                if at >= recent_start and any(window.samples for window in halves[index]):
                    halves[index] = (_Window(), _Window())
                continue
            latest[index] = (at, reachable)
            if at < recent_start:
                baselines[index].add(at, up, rtt)
            else:
                halves[index][int(at >= midpoint)].add(at, up, rtt)

    signals = (_signal(target, baselines[index], halves[index], latest[index], as_of, check_interval, minimum)
               for index, (target, minimum) in enumerate(zip(targets, (GATEWAY_MIN_INCREASE_MS, EXTERNAL_MIN_INCREASE_MS),
                                                             strict=True)))
    return _snapshot(as_of, check_interval, *signals)


def age_quality(quality, *, as_of):
    """Mark old worker snapshots stale when read without requerying probe history."""
    aged = {}
    for kind in ('gateway', 'external'):
        signal = quality[kind]
        at = signal['last_sample_at']
        if at and as_of - datetime.fromisoformat(at.removesuffix('Z')) > timedelta(seconds=quality['stale_after_s']):
            aged[kind] = {**signal, 'state': 'stale', 'reasons': []}
    return {**quality, **aged} if aged else quality
