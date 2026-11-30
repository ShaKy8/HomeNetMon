"""Show probe replies and misses in UTC buckets without changing the samples."""

from datetime import timedelta
from math import ceil, isfinite
from statistics import median

from core.error_handler import ValidationError

DEVICE_BUCKET_MINUTES = {1: 10, 6: 15, 24: 15, 168: 60, 720: 360}


def device_history_hours(value):
    if value not in ('1', '6', '24', '168', '720'):
        raise ValidationError('hours must be 1, 6, 24, 168, or 720.', field='hours')
    return int(value)


def latency_stats(samples):
    """Count recorded outcomes and summarize finite RTTs for successful replies."""
    replies = sorted(rtt for replied, rtt in samples if replied and rtt is not None and rtt >= 0 and isfinite(rtt))
    return {
        'samples': len(samples),
        'misses': sum(replied is False for replied, _ in samples),
        'median_ms': round(median(replies), 2) if replies else None,
        'p95_ms': round(replies[ceil(len(replies) * 0.95) - 1], 2) if replies else None,
        'peak_ms': round(replies[-1], 2) if replies else None,
    }


def _bucket_start(at, minutes):
    midnight = at.replace(hour=0, minute=0, second=0, microsecond=0)
    minute_of_day = at.hour * 60 + at.minute
    return midnight + timedelta(minutes=minute_of_day // minutes * minutes)


def latency_buckets(samples, since, through, minutes):
    """Bucket window-filtered samples, including partial edge and empty buckets."""
    first = _bucket_start(since, minutes)
    last = _bucket_start(through, minutes)
    step = timedelta(minutes=minutes)
    buckets = {first + index * step: [] for index in range((last - first) // step + 1)}
    for at, replied, rtt in samples:
        buckets[_bucket_start(at, minutes)].append((replied, rtt))
    return [{'at': at.isoformat() + 'Z', **latency_stats(points)} for at, points in buckets.items()]
