from dataclasses import dataclass, replace
from datetime import datetime, timedelta

import pytest

from monitoring.wan_quality import age_quality, evaluate_quality

AT = datetime(2026, 11, 29, 12)
GATEWAY = '192.168.1.1'
PRIMARY = '1.1.1.1'


@dataclass
class Sample:
    timestamp: datetime
    gateway_ip: str | None = GATEWAY
    gateway_up: bool = True
    gateway_rtt_ms: float | None = 0.65
    target: str | None = PRIMARY
    internet_up: bool = True
    target_rtt_ms: float | None = 14.0
    secondary_up: bool | None = None
    secondary_rtt_ms: float | None = None


def baseline(**kwargs):
    return [Sample(AT - timedelta(hours=24, minutes=-20 * index), **kwargs) for index in range(60)]


def recent(**kwargs):
    return [Sample(AT - timedelta(minutes=offset), **kwargs) for offset in range(29, -1, -1)]


def evaluate(rows, **kwargs):
    return evaluate_quality(rows, **{'as_of': AT, 'gateway_ip': GATEWAY, 'primary_target': PRIMARY, **kwargs})


def test_sustained_latency_uses_target_specific_floors_and_disjoint_windows():
    older = Sample(AT - timedelta(days=8), gateway_rtt_ms=50, target_rtt_ms=500)
    future = Sample(AT + timedelta(seconds=1), gateway_rtt_ms=50, target_rtt_ms=500)
    result = evaluate([older, *baseline(), *recent(gateway_rtt_ms=4.5, target_rtt_ms=32), future])
    assert result['evaluated_at'] == '2026-11-29T12:00:00Z'
    assert result['recent_minutes'] == 30 and result['baseline_days'] == 7
    for kind, expected in (('gateway', (0.65, 4.5)), ('external', (14.0, 32.0))):
        signal = result[kind]
        assert signal['state'] == 'degraded' and signal['reasons'] == ['latency']
        assert signal['baseline'] == {'samples': 60, 'misses': 0, 'median_ms': expected[0]}
        assert signal['recent'] == {'samples': 30, 'misses': 0, 'median_ms': expected[1]}


def test_one_slow_half_and_tiny_absolute_increases_do_not_trigger():
    samples = [replace(row, target_rtt_ms=90) if row.timestamp >= AT - timedelta(minutes=15) else row
               for row in recent(gateway_rtt_ms=2.5)]
    result = evaluate(baseline() + samples)
    assert result['gateway']['state'] == 'normal' and result['external']['state'] == 'normal'
    assert result['external']['recent']['median_ms'] > 50


def test_fallback_latency_is_not_used_and_sustained_primary_misses_are_counted():
    samples = recent()
    for index in (1, 2, 4, 6, 9, 16, 18, 22, 25, 29):
        samples[index] = replace(samples[index], internet_up=False, target_rtt_ms=None,
                                 secondary_up=True, secondary_rtt_ms=800)
    external = evaluate(baseline() + samples)['external']
    assert external['state'] == 'degraded' and external['reasons'] == ['misses']
    assert external['recent'] == {'samples': 30, 'misses': 10, 'median_ms': 14.0}


def test_matching_targets_are_independent_and_returning_to_an_old_target_restarts_recent_evidence():
    older = baseline() + [Sample(AT - timedelta(minutes=55), gateway_ip='192.168.1.2', gateway_rtt_ms=90,
                                 target=PRIMARY, target_rtt_ms=14)]
    latest = recent(gateway_rtt_ms=4.5, target_rtt_ms=32)
    latest[17] = replace(latest[17], target='8.8.8.8', target_rtt_ms=200)
    result = evaluate(older + latest)
    assert result['gateway']['state'] == 'degraded' and result['gateway']['baseline']['samples'] == 60
    assert result['external']['state'] == 'insufficient'
    assert result['external']['baseline'] == {'samples': 61, 'misses': 0, 'median_ms': 14.0}
    assert result['external']['recent']['samples'] == 12


def test_sparse_sample_history_cannot_evaluate_slowdown_in_either_window():
    concentrated = [Sample(AT - timedelta(minutes=90 - index)) for index in range(60)]
    assert evaluate(concentrated + recent(target_rtt_ms=50))['external']['state'] == 'insufficient'
    bursts = [Sample(AT - timedelta(minutes=16, seconds=index), target_rtt_ms=50) for index in range(5, 0, -1)]
    bursts += [Sample(AT - timedelta(seconds=index), target_rtt_ms=50) for index in range(5, 0, -1)]
    assert evaluate(baseline() + bursts)['external']['state'] == 'insufficient'


@pytest.mark.parametrize(('secondary', 'expected'), [(None, 'unknown'), (False, 'unreachable'), (True, 'degraded')])
def test_latest_observation_gates_latency_state(secondary, expected):
    samples = recent(target_rtt_ms=40)
    samples[-1] = replace(samples[-1], internet_up=False, target_rtt_ms=None, secondary_up=secondary)
    external = evaluate(baseline() + samples)['external']
    assert external['state'] == expected
    if expected != 'degraded':
        assert external['reasons'] == []


def test_ageing_a_cached_result_clears_warning_without_mutating_worker_state():
    result = evaluate(baseline() + recent(gateway_rtt_ms=8, target_rtt_ms=50))
    aged = age_quality(result, as_of=AT + timedelta(seconds=result['stale_after_s'] + 1))
    assert aged['gateway']['state'] == aged['external']['state'] == 'stale'
    assert aged['external']['reasons'] == [] and result['external']['reasons'] == ['latency']
    assert aged['external']['recent'] == result['external']['recent']
    assert evaluate(baseline(), gateway_ip=None)['gateway']['state'] == 'unknown'
