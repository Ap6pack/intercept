"""Tests for surveillance and public-safety equipment detection."""

from datetime import datetime, timedelta

import pytest
from flask import Flask

import routes.surveillance as route
from utils.bluetooth.models import BTDeviceAggregate
from utils.surveillance import ADDRESS_BLOCKS, assess_police_vehicle, identify_bluetooth, identify_wifi
from utils.wifi.models import WiFiAccessPoint, WiFiClient
from utils.wifi.parsers.airodump import parse_airodump_csv
from utils.wifi.scanner import UnifiedWiFiScanner


@pytest.mark.parametrize('kwargs,category,confidence', [
    ({'manufacturer_id': 0x034D}, 'body_camera', 'medium'),
    ({'service_uuids': ['0000fe6b-0000-1000-8000-00805f9b34fb']}, 'body_camera', 'medium'),
    ({'address': '00:25:DF:00:53:01', 'address_type': 'public'}, 'body_camera', 'medium'),
    ({'manufacturer_id': 0x04EC}, 'public_safety', 'low'),
    ({'manufacturer_id': 0x09C8}, 'plate_reader', 'low'),
    ({'manufacturer_id': 0x09C8, 'manufacturer_data': b'\x00\x00TN72023022000771'}, 'plate_reader', 'high'),
    ({'name': 'FS Ext Battery'}, 'plate_reader', 'high'),
    ({'name': 'Penguin-0123456789'}, 'plate_reader', 'high'),
    ({'service_uuids': ['3100', '3200', '3300']}, 'gunshot_detector', 'medium'),
])
def test_bluetooth_equipment(kwargs, category, confidence):
    found = identify_bluetooth(**kwargs)
    assert (found['category'], found['confidence']) == (category, confidence)
    assert found['evidence']


@pytest.mark.parametrize('kwargs', [
    {},
    {'manufacturer_id': 0x004C, 'manufacturer_data': b'TN72023022000771'},
    {'name': 'Penguin'}, {'name': '0123456789'}, {'name': 'Flocked Speaker'},
    {'service_uuids': ['3100', '180f']},
    {'service_uuids': ['12345678-fe6b-1000-8000-00805f9b34fb']},
    {'address': 'B4:1E:52:00:53:01', 'address_type': 'random'},  # Chance match
])
def test_ordinary_bluetooth(kwargs):
    assert identify_bluetooth(**kwargs) is None


@pytest.mark.parametrize('args,category,confidence', [
    (('B4:1E:52:00:53:01',), 'plate_reader', 'high'),
    (('b4-1e-52-00-53-01',), 'plate_reader', 'high'),
    (('02:00:5E:00:53:01', 'Flock-A1B2C3'), 'plate_reader', 'high'),
    (('9C:2F:9D:00:53:01', None, True), 'plate_reader', 'low'),
    (('00:1D:96:00:53:01',), 'body_camera', 'medium'),
    (('00:30:44:00:53:01',), 'vehicle_router', 'low'),
])
def test_wifi_equipment(args, category, confidence):
    found = identify_wifi(*args)
    assert (found['category'], found['confidence']) == (category, confidence)


@pytest.mark.parametrize('args', [
    (None,), ('',), ('02:00:5E:00:53:01', 'Flock of Seagulls'), ('02:00:5E:00:53:01', 'Flock-Party'),
    ('9C:2F:9D:00:53:01', None, False),  # A laptop that has joined a network
])
def test_ordinary_wifi(args):
    assert identify_wifi(*args) is None


def test_address_blocks_are_well_formed():
    assert all(len(b) == 6 and int(b, 16) >= 0 for b in ADDRESS_BLOCKS)


def test_one_maker_seen_twice_is_not_double_evidence():
    once = identify_bluetooth(manufacturer_id=0x034D)
    twice = identify_bluetooth(manufacturer_id=0x034D, service_uuids=['fe6b', 'fe6c'])
    assert once['score'] == twice['score']


def _match(found, age=0):
    return {**found, 'age_seconds': age}


def test_police_vehicle_needs_equipment_and_router_together():
    axon = identify_bluetooth(manufacturer_id=0x034D)
    radio = identify_bluetooth(manufacturer_id=0x04EC)
    router = identify_wifi('00:30:44:00:53:01')
    flock = identify_wifi('B4:1E:52:00:53:01')
    assert assess_police_vehicle([_match(axon), _match(radio)]) is None  # Could be an officer on foot
    assert assess_police_vehicle([_match(router), _match(flock)]) is None
    assert assess_police_vehicle([_match(axon, age=600), _match(router)]) is None
    assert assess_police_vehicle([_match(radio), _match(router)])['confidence'] == 'low'
    assert assess_police_vehicle([_match(axon), _match(router)])['confidence'] == 'medium'


def test_endpoint_merges_both_scanners(monkeypatch):
    now = datetime.now()

    class Bluetooth:
        def get_devices(self):
            return [
                BTDeviceAggregate(device_id='1', address='D2:00:5E:00:53:01', address_type='random', protocol='ble',
                                  manufacturer_id=0x034D, rssi_current=-70, first_seen=now, last_seen=now),
                BTDeviceAggregate(device_id='2', address='D2:00:5E:00:53:02', address_type='random', protocol='ble',
                                  name='Headphones', first_seen=now, last_seen=now),
            ]

    class Wifi:
        access_points = [WiFiAccessPoint(bssid='00:30:44:00:53:01', essid='unit', last_seen=now)]
        clients = [
            WiFiClient(mac='B4:1E:52:00:53:01', rssi_current=-80, last_seen=now - timedelta(seconds=30)),
            WiFiClient(mac='B4:1E:52:00:53:02', last_seen=now - timedelta(hours=1)),  # Driven past earlier
        ]

    monkeypatch.setattr(route, 'get_bluetooth_scanner', Bluetooth)
    monkeypatch.setattr(route, 'get_wifi_scanner', Wifi)
    app = Flask(__name__)
    app.register_blueprint(route.surveillance_bp)
    data = app.test_client().get('/api/surveillance/detections').get_json()

    assert data['count'] == 3
    assert [d['source'] for d in data['detections']] == ['wifi_client', 'bluetooth', 'wifi_network']
    assert data['police_vehicle']['evidence'] == ['Axon equipment', 'Cradlepoint router']
    assert Bluetooth().get_devices()[0].to_summary_dict()['surveillance']['category'] == 'body_camera'
    assert Bluetooth().get_devices()[1].to_dict()['surveillance'] is None


def test_deep_scan_ages_devices_that_went_quiet(tmp_path):
    """airodump-ng repeats every device in each file, so its own times must be used."""
    now = datetime.now().replace(microsecond=0)

    def scan(old, new):
        path = tmp_path / 'scan-01.csv'
        path.write_bytes((
            '\r\nBSSID, First time seen, Last time seen, channel, Speed, Privacy, Cipher, Authentication, Power, '
            '# beacons, # IV, LAN IP, ID-length, ESSID, Key\r\n'
            f'00:30:44:00:53:01, {old}, {old},  6,  54, WPA2, CCMP, PSK, -65, 100, 10,   0.  0.  0.  0,   4, unit, \r\n'
            '\r\nStation MAC, First time seen, Last time seen, Power, # packets, BSSID, Probed ESSIDs\r\n'
            f'B4:1E:52:00:53:01, {old}, {old}, -70,       50, (not associated) ,\r\n'
            f'9C:2F:9D:00:53:01, {old}, {new}, -60,       50, (not associated) ,\r\n'
        ).encode())
        return parse_airodump_csv(str(path))

    scanner = UnifiedWiFiScanner()
    for new in (now - timedelta(seconds=20), now - timedelta(seconds=5)):
        networks, clients = scan(now - timedelta(minutes=10), new)
        for network in networks:
            scanner._process_observation(network)
        for client in clients:
            scanner._process_client(client)

    ages = {c.mac: (round(c.age_seconds, -1), c.seen_count) for c in scanner.clients}
    assert ages['B4:1E:52:00:53:01'] == (600, 1)
    assert ages['9C:2F:9D:00:53:01'][1] == 2
    assert scanner.access_points[0].age_seconds >= 600
    assert {c.surveillance['category'] for c in scanner.clients} == {'plate_reader'}
