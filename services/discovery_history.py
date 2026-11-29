from datetime import datetime

from models import DiscoveryRun, db
from services.device_counts import current_network_range, parse_network


def record_run(snapshot, network_range):
    """Save a finished run after the inventory transaction has ended."""
    network = parse_network(network_range)
    db.session.add(DiscoveryRun(
        finished_at=datetime.fromisoformat(snapshot['finished_at'].removesuffix('Z')),
        network_range=str(network) if network is not None else None,
        status=snapshot['status'],
        snapshot=snapshot,
    ))
    db.session.commit()


def recent_discovery():
    """Return recent outcomes and observed timings for the configured network."""
    recent = DiscoveryRun.query.order_by(DiscoveryRun.id.desc())
    successful = recent.filter(DiscoveryRun.status == 'completed')
    last_success = successful.first()
    network = parse_network(current_network_range())
    typical = None
    if network is not None:
        samples = successful.filter(DiscoveryRun.network_range == str(network)).limit(10).all()
        durations = [run.snapshot['duration_seconds'] for run in samples if run.snapshot.get('duration_seconds') is not None]
        if len(durations) >= 3:
            typical = {
                'min_seconds': min(durations), 'max_seconds': max(durations), 'sample_count': len(durations),
            }
    return {
        'last_success': last_success.snapshot if last_success else None,
        'recent_runs': [run.snapshot for run in recent.limit(5)],
        'typical_duration': typical,
    }
