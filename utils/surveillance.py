"""
Recognise surveillance and public-safety equipment from what it broadcasts.

Works on passive observations from any Wi-Fi or Bluetooth adapter, including USB
dongles. A Wi-Fi adapter in monitor mode also sees client devices, which is how
plate readers and in-car equipment usually appear.

Matches describe equipment that is nearby now. They are signatures, not proof, and
say nothing about who is using a device. Nothing is stored here.

Evidence strength, strongest first:
- codes and address blocks registered to the maker (Bluetooth SIG, IEEE)
- formats documented by public field research (names, battery serials)
- parts makers whose hardware is also in ordinary products
"""

from __future__ import annotations

import re
from dataclasses import dataclass

PLATE_READER = 'plate_reader'
BODY_CAMERA = 'body_camera'
PUBLIC_SAFETY = 'public_safety'
GUNSHOT_DETECTOR = 'gunshot_detector'
VEHICLE_ROUTER = 'vehicle_router'

LABELS = {
    PLATE_READER: 'Plate reader',
    BODY_CAMERA: 'Body or in-car camera',
    PUBLIC_SAFETY: 'Public-safety radio',
    GUNSHOT_DETECTOR: 'Gunshot detector',
    VEHICLE_ROUTER: 'Vehicle or site router',
}

# A sighting older than this is not "nearby now".
RECENT_SECONDS = 120


@dataclass(frozen=True)
class Clue:
    category: str
    name: str
    score: int
    evidence: str


def _clue(category: str, name: str, score: int, evidence: str) -> Clue:
    return Clue(category, name, score, evidence)


_AXON = _clue(BODY_CAMERA, 'Axon equipment', 78, 'Uses a code registered to Axon, which makes body cameras and Tasers')
_MOTOROLA = _clue(PUBLIC_SAFETY, 'Motorola Solutions equipment', 55,
                  'Uses a code registered to Motorola Solutions. Police, security guards and shops use its radios')

COMPANY_IDS = {
    0x034D: _AXON,
    0x04EC: _MOTOROLA,
    0x09C8: _clue(PLATE_READER, 'Possible Flock battery', 45,
                  'Uses the XUNTONG maker code, reported on Flock batteries and also sold elsewhere'),
}

SERVICE_UUIDS = {
    'fe6b': _AXON, 'fe6c': _AXON, 'fc81': _AXON,
    'fd8e': _MOTOROLA, 'fe04': _MOTOROLA,
}

# Public field research on Raven units. The numbers are not registered to anyone, so several must match.
RAVEN_SERVICES = {'3100', '3200', '3300', '3400', '3500'}

_ROUTER_NOTE = 'Common in police cars, and also in ambulances, buses, shops and offices'


def _owned(prefixes: str, category: str, name: str, score: int, owner: str, note: str = '') -> dict[str, Clue]:
    evidence = f'Address block is registered to {owner}' + (f'. {note}' if note else '')
    return {prefix: _clue(category, name, score, evidence) for prefix in prefixes.split()}


ADDRESS_BLOCKS = {
    **_owned('B41E52', PLATE_READER, 'Flock Safety equipment', 88, 'Flock Safety'),
    **_owned('0CBF15 00BF15', PLATE_READER, 'Genetec equipment', 50, 'Genetec',
             'It makes plate readers and other camera systems'),
    **_owned('009043 004075 00408E 00A080 002031 00604F 0020B3 008046 0000A5 00908B', PLATE_READER,
             'Tattile equipment', 50, 'Tattile', 'It makes plate readers and industrial cameras'),
    **_owned('00173D', PLATE_READER, 'Neology equipment', 50, 'Neology', 'It makes plate readers and toll systems'),
    **_owned('0025DF', BODY_CAMERA, 'Axon equipment', 78, 'Axon', 'It makes body cameras and Tasers'),
    **_owned('0023BD', BODY_CAMERA, 'Digital Ally equipment', 75, 'Digital Ally', 'It makes body and in-car cameras'),
    **_owned('001D96', BODY_CAMERA, 'WatchGuard Video equipment', 75, 'WatchGuard Video', 'It makes police cameras'),
    **_owned('00047D 001F92 4CCC34 001885 10746F B8E28C 9C862B', PUBLIC_SAFETY, 'Motorola Solutions equipment', 55,
             'Motorola Solutions', 'Police, security guards and shops use its radios'),
    **_owned('D411D6', GUNSHOT_DETECTOR, 'ShotSpotter equipment', 80, 'ShotSpotter'),
    **_owned('003044 00E01C', VEHICLE_ROUTER, 'Cradlepoint router', 40, 'Cradlepoint', _ROUTER_NOTE),
    **_owned('50139D 84DB2F 64CE6E CC934A 00A0D5 28A331', VEHICLE_ROUTER, 'Sierra Wireless router', 40,
             'Sierra Wireless', _ROUTER_NOTE),
    **_owned('6CA3D3 D413F8 00116E 1056CA A8C0EA 001ADD', VEHICLE_ROUTER, 'Peplink router', 35, 'Peplink', _ROUTER_NOTE),
}

# Lite-On blocks read from the labels of two Flock cameras. The same modules are in laptops and TVs.
FLOCK_MODULE_BLOCKS = {'9C2F9D', '744CA1'}

_BASE_UUID = '-0000-1000-8000-00805f9b34fb'


def _short_uuid(uuid: str) -> str:
    value = str(uuid).lower()
    return value[4:8] if value.endswith(_BASE_UUID) and value.startswith('0000') else value


def _block(address: str | None) -> str:
    return re.sub(r'[^0-9A-F]', '', (address or '').upper())[:6]


def _summarise(clues: list[Clue]) -> dict | None:
    if not clues:
        return None
    # One maker seen through several of its codes is one clue, not several.
    clues = list({(c.category, c.name, c.evidence): c for c in clues}.values())
    best = max(clues, key=lambda c: c.score)
    same = [c for c in clues if c.category == best.category]
    miss = 1.0
    for clue in same:
        miss *= 1 - clue.score / 100
    score = max(best.score, min(95, round(100 * (1 - miss))))
    return {
        'category': best.category,
        'label': LABELS[best.category],
        'name': best.name,
        'score': score,
        'confidence': 'high' if score >= 80 else 'medium' if score >= 60 else 'low',
        'evidence': [c.evidence for c in sorted(same, key=lambda c: -c.score)],
    }


def identify_bluetooth(
    address: str | None = None,
    address_type: str | None = None,
    name: str | None = None,
    manufacturer_id: int | None = None,
    manufacturer_data: bytes | None = None,
    service_uuids: list[str] | None = None,
) -> dict | None:
    """Identify equipment from one Bluetooth device, or return None."""
    clues = []
    if manufacturer_id in COMPANY_IDS:
        clues.append(COMPANY_IDS[manufacturer_id])
        if manufacturer_id == 0x09C8 and re.search(rb'TN\d{8,}', manufacturer_data or b''):
            clues.append(_clue(PLATE_READER, 'Flock external battery', 85,
                               'Sends a serial number in the format reported on Flock batteries'))

    uuids = {_short_uuid(u) for u in service_uuids or []}
    clues += [clue for uuid, clue in SERVICE_UUIDS.items() if uuid in uuids]
    if len(RAVEN_SERVICES & uuids) >= 3:
        clues.append(_clue(GUNSHOT_DETECTOR, 'Flock Raven gunshot detector', 70,
                           'Offers the group of services reported on Raven units'))

    label = (name or '').strip()
    if re.fullmatch(r'FS Ext Battery|Penguin-\d{10}', label, re.IGNORECASE):
        clues.append(_clue(PLATE_READER, 'Flock external battery', 80, f'Name "{label}" matches Flock batteries'))
    elif re.match(r'flock\b', label, re.IGNORECASE):
        clues.append(_clue(PLATE_READER, 'Possible Flock equipment', 50, f'Name "{label}" mentions Flock'))

    # A random address can match a registered block by chance.
    if (address_type or '').lower() == 'public' and _block(address) in ADDRESS_BLOCKS:
        clues.append(ADDRESS_BLOCKS[_block(address)])
    return _summarise(clues)


def identify_wifi(address: str | None, ssid: str | None = None, searching: bool = False) -> dict | None:
    """
    Identify equipment from one Wi-Fi access point or client, or return None.

    searching: a client that has not joined a network and names none in its probe requests.
    """
    clues = []
    block = _block(address)
    if block in ADDRESS_BLOCKS:
        clues.append(ADDRESS_BLOCKS[block])
    if searching and block in FLOCK_MODULE_BLOCKS:
        clues.append(_clue(PLATE_READER, 'Possible Flock camera', 35,
                           'Radio module type found in Flock cameras, searching for any network. '
                           'Laptops and TVs use the same modules'))
    label = (ssid or '').strip()
    if re.fullmatch(r'Flock-[0-9A-F]{4,12}', label, re.IGNORECASE):
        clues.append(_clue(PLATE_READER, 'Flock plate reader', 85, f'Network name "{label}" matches Flock cameras'))
    elif re.fullmatch(r'flock', label, re.IGNORECASE):
        clues.append(_clue(PLATE_READER, 'Possible Flock equipment', 50, 'Network name is "Flock"'))
    return _summarise(clues)


def assess_police_vehicle(matches: list[dict]) -> dict | None:
    """
    Judge from current matches whether a police vehicle may be nearby.

    One signal cannot show this: an officer on foot carries the same equipment, and
    routers are in many vehicles. It takes police equipment and a vehicle router together.
    """
    current = [m for m in matches if m.get('age_seconds', 0) <= RECENT_SECONDS]
    routers = [m for m in current if m['category'] == VEHICLE_ROUTER]
    cameras = [m for m in current if m['category'] == BODY_CAMERA and m['score'] >= 60]
    radios = [m for m in current if m['category'] == PUBLIC_SAFETY]
    if not routers or not (cameras or radios):
        return None
    evidence = sorted({m['name'] for m in cameras + radios}) + sorted({m['name'] for m in routers})
    return {
        'confidence': 'medium' if cameras else 'low',
        'evidence': evidence,
        'note': 'These signals are present together. They may come from separate places.',
    }
