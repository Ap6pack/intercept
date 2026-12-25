"""Surveillance and public-safety equipment heard by the Wi-Fi and Bluetooth scanners."""

from __future__ import annotations

from flask import Blueprint, jsonify

from utils.bluetooth import get_bluetooth_scanner
from utils.bluetooth.constants import DEVICE_STALE_TIMEOUT
from utils.surveillance import assess_police_vehicle
from utils.wifi import get_wifi_scanner

surveillance_bp = Blueprint('surveillance', __name__, url_prefix='/api/surveillance')


def collect_matches() -> list[dict]:
    """Current matches from both scanners, strongest first. Nothing is stored."""
    wifi = get_wifi_scanner()
    heard = [('bluetooth', d.address, d) for d in get_bluetooth_scanner().get_devices()]
    heard += [('wifi_network', n.bssid, n) for n in wifi.access_points]
    heard += [('wifi_client', c.mac, c) for c in wifi.clients]

    matches = []
    for source, address, device in heard:
        found = device.surveillance if device.age_seconds <= DEVICE_STALE_TIMEOUT else None
        if found:
            matches.append({
                **found,
                'source': source,
                'address': address,
                'rssi': device.rssi_current,
                'last_seen': device.last_seen.isoformat(),
                'age_seconds': round(device.age_seconds, 1),
            })
    matches.sort(key=lambda m: (-m['score'], m['age_seconds']))
    return matches


@surveillance_bp.route('/detections', methods=['GET'])
def detections():
    """List equipment matches, and whether together they suggest a police vehicle."""
    matches = collect_matches()
    return jsonify({
        'count': len(matches),
        'detections': matches,
        'police_vehicle': assess_police_vehicle(matches),
    })
