"""ARP binding guard for one switched access segment."""

from __future__ import annotations

ERROR = "invalid arp shield request"
STAGES = ("document", "frame", "binding", "trust", "claim", "emit")
MODES = ("enforce", "observe")
DEFAULT_MODE = "enforce"
ACTIONS = ("installed", "refreshed", "observed")
MIN_BINDINGS = 2
MAX_BINDINGS = 16
MIN_BURST = 1
MAX_BURST = 8
MIN_WINDOW = 1
MAX_WINDOW = 60
LEASE_FACTOR = 4
MAX_STAMP = 1000000
MIN_VLAN = 1
MAX_VLAN = 4094
MIN_PREFIX = 16
MAX_PREFIX = 30
BROADCAST = "ff:ff:ff:ff:ff:ff"
ZERO_MAC = "00:00:00:00:00:00"
HEX = frozenset("0123456789abcdef")


def _fail():
    raise ValueError(ERROR)


def _count(value, low, high):
    if not isinstance(value, int) or isinstance(value, bool):
        _fail()
    if not low <= value <= high:
        _fail()
    return value


def _text(value, low, high):
    if not isinstance(value, str) or not value.isascii():
        _fail()
    if not low <= len(value) <= high:
        _fail()
    return value


def _port(value):
    text = _text(value, 5, 8)
    if not text.startswith("gi0/"):
        _fail()
    tail = text[4:]
    if not tail.isdigit() or not 1 <= len(tail) <= 2:
        _fail()
    if not 0 <= int(tail) <= 48:
        _fail()
    return text


def _mac(value, allow_broadcast=False):
    text = _text(value, 17, 17)
    parts = text.split(":")
    if len(parts) != 6:
        _fail()
    for part in parts:
        if len(part) != 2:
            _fail()
        if any(char not in HEX for char in part):
            _fail()
    if text == ZERO_MAC:
        _fail()
    if text == BROADCAST:
        if allow_broadcast:
            return text
        _fail()
    # The least significant bit of the first octet is the multicast bit;
    # every media address on the wire must be a unicast address.
    if int(parts[0], 16) & 0x01:
        _fail()
    return text


def _ipv4(value):
    text = _text(value, 7, 15)
    parts = text.split(".")
    if len(parts) != 4:
        _fail()
    numbers = []
    for part in parts:
        if not 1 <= len(part) <= 3 or not part.isdigit():
            _fail()
        if len(part) > 1 and part[0] == "0":
            _fail()
        number = int(part)
        if number > 255:
            _fail()
        numbers.append(number)
    if not 1 <= numbers[0] <= 223:
        _fail()
    return text


def _prefix(value):
    if not isinstance(value, str) or not value.isascii() or not value.isdigit():
        _fail()
    if len(value) > 1 and value[0] == "0":
        _fail()
    return _count(int(value), MIN_PREFIX, MAX_PREFIX)


def _network(value):
    text = _text(value, 9, 18)
    if text.count("/") != 1:
        _fail()
    base, _, width = text.partition("/")
    _ipv4(base)
    _prefix(width)
    return text


def _value(address):
    number = 0
    for part in address.split("."):
        number = (number << 8) | int(part)
    return number


def _shift(network):
    return 32 - int(network.partition("/")[2])


def _base(network):
    shift = _shift(network)
    return (_value(network.partition("/")[0]) >> shift) << shift


def _last(network):
    return _base(network) | ((1 << _shift(network)) - 1)


def _hosts(network):
    return _base(network) + 1, _last(network) - 1


def _in_network(address, network):
    shift = _shift(network)
    return _value(address) >> shift == _base(network) >> shift


def profile(mode=DEFAULT_MODE):
    """Report the vocabulary, the stage order and the guard budgets."""
    if mode not in MODES:
        _fail()
    return {
        "mode": mode,
        "modes": list(MODES),
        "stages": list(STAGES),
        "actions": list(ACTIONS),
        "max_bindings": MAX_BINDINGS,
        "max_window": MAX_WINDOW,
        "max_burst": MAX_BURST,
        "lease_factor": LEASE_FACTOR,
    }


def parse_segment(document):
    """Validate one segment policy document and freeze its tables."""
    if not isinstance(document, dict):
        _fail()
    if set(document) != {"segment", "limits", "trusted_ports", "reservations", "bindings"}:
        _fail()
    segment = document["segment"]
    if not isinstance(segment, dict) or set(segment) != {"vlan", "network", "gateway"}:
        _fail()
    vlan = _count(segment["vlan"], MIN_VLAN, MAX_VLAN)
    network = _network(segment["network"])
    gateway = _ipv4(segment["gateway"])
    if not _in_network(gateway, network):
        _fail()
    low, high = _hosts(network)
    if not low <= _value(gateway) <= high:
        _fail()
    limits = document["limits"]
    if not isinstance(limits, dict) or set(limits) != {"burst", "window", "max_bindings"}:
        _fail()
    burst = _count(limits["burst"], MIN_BURST, MAX_BURST)
    window = _count(limits["window"], MIN_WINDOW, MAX_WINDOW)
    cap = _count(limits["max_bindings"], MIN_BINDINGS, MAX_BINDINGS)
    ports = document["trusted_ports"]
    if not isinstance(ports, list) or not 1 <= len(ports) <= 4:
        _fail()
    trusted = []
    for item in ports:
        port = _port(item)
        if port in trusted:
            _fail()
        trusted.append(port)
    reservations = document["reservations"]
    if not isinstance(reservations, list) or not 1 <= len(reservations) <= 8:
        _fail()
    frozen_reservations = []
    addresses = set()
    macs = set()
    for entry in reservations:
        if not isinstance(entry, dict) or set(entry) != {"address", "mac"}:
            _fail()
        address = _ipv4(entry["address"])
        mac = _mac(entry["mac"])
        if address in addresses or mac in macs:
            _fail()
        if not low <= _value(address) <= high:
            _fail()
        addresses.add(address)
        macs.add(mac)
        frozen_reservations.append({"address": address, "mac": mac})
    if gateway not in addresses:
        _fail()
    bindings = document["bindings"]
    if not isinstance(bindings, list) or len(bindings) > cap:
        _fail()
    frozen_bindings = []
    bound_addresses = set()
    bound_macs = set()
    for entry in bindings:
        if not isinstance(entry, dict) or set(entry) != {"address", "mac", "port"}:
            _fail()
        address = _ipv4(entry["address"])
        mac = _mac(entry["mac"])
        port = _port(entry["port"])
        if address in bound_addresses or mac in bound_macs:
            _fail()
        if not low <= _value(address) <= high:
            _fail()
        for item in frozen_reservations:
            if item["address"] == address and item["mac"] != mac:
                _fail()
        bound_addresses.add(address)
        bound_macs.add(mac)
        frozen_bindings.append({"address": address, "mac": mac, "port": port})
    return {
        "vlan": vlan,
        "network": network,
        "gateway": gateway,
        "limits": {"burst": burst, "window": window, "max_bindings": cap},
        "trusted_ports": trusted,
        "reservations": frozen_reservations,
        "bindings": frozen_bindings,
    }


def read_frame(frame):
    """Validate one ARP frame on the wire and return its frozen fields."""
    if not isinstance(frame, dict):
        _fail()
    keys = {
        "op",
        "sender_address",
        "sender_mac",
        "target_address",
        "target_mac",
        "gratuitous",
        "port",
        "timestamp",
        "history",
    }
    if set(frame) != keys:
        _fail()
    op = frame["op"]
    if op not in ("request", "reply"):
        _fail()
    if not isinstance(frame["gratuitous"], bool):
        _fail()
    stamp = _count(frame["timestamp"], 0, MAX_STAMP)
    history = frame["history"]
    if not isinstance(history, list) or len(history) > MAX_BURST:
        _fail()
    last = -1
    frozen_history = []
    for past in history:
        value = _count(past, 0, MAX_STAMP)
        if value <= last or value > stamp:
            _fail()
        last = value
        frozen_history.append(value)
    sender = _ipv4(frame["sender_address"])
    target = _ipv4(frame["target_address"])
    sender_mac = _mac(frame["sender_mac"])
    if op == "request":
        # An ARP request targets the broadcast media address exactly.
        if frame["target_mac"] != BROADCAST:
            _fail()
        target_mac = BROADCAST
    else:
        # A reply is unicast: its target must be a valid unicast MAC, never
        # the broadcast address.
        target_mac = _mac(frame["target_mac"])
    if frame["gratuitous"]:
        # A gratuitous ARP must carry reply semantics and claim that the
        # sender and target addresses are the same.
        if op != "reply" or sender != target:
            _fail()
    port = _port(frame["port"])
    return {
        "op": op,
        "sender_address": sender,
        "sender_mac": sender_mac,
        "target_address": target,
        "target_mac": target_mac,
        "gratuitous": frame["gratuitous"],
        "port": port,
        "timestamp": stamp,
        "history": frozen_history,
    }


def reserved_for(state, address):
    """Return the reserved MAC of one address, or an empty string."""
    if not isinstance(address, str):
        _fail()
    for entry in state["reservations"]:
        if entry["address"] == address:
            return entry["mac"]
    return ""


def classify(state, port):
    """Report whether one port is a trust anchor of the segment."""
    text = _port(port)
    if text in state["trusted_ports"]:
        return "trusted"
    return "untrusted"


def claim_pressure(state, fields):
    """Count the claims of one speaker that are still inside the window."""
    window = state["limits"]["window"]
    stamp = fields["timestamp"]
    total = 0
    for past in fields["history"]:
        # The window is half-open: an entry exactly on the boundary is aged
        # out and is not counted.
        if stamp - past < window:
            total += 1
    return total


def _frame_reason(state, fields):
    low, high = _hosts(state["network"])
    for key in ("sender_address", "target_address"):
        if not low <= _value(fields[key]) <= high:
            return "bad_frame"
    return ""


def _binding_reason(state, fields):
    address = fields["sender_address"]
    mac = fields["sender_mac"]
    # Every reserved address is authoritative, not just the gateway: a report
    # that disagrees with the reserved (address, media-address) pair is a
    # binding-integrity violation.
    for entry in state["reservations"]:
        if entry["address"] == address and entry["mac"] != mac:
            return "reserved_conflict"
    # The same media address bound to another address is a duplicate identity.
    for entry in state["bindings"]:
        if entry["mac"] == mac and entry["address"] != address:
            return "mac_duplicate"
    # The same address bound to another media address is a takeover. An exact
    # (address, mac) match is a legitimate refresh and must pass.
    for entry in state["bindings"]:
        if entry["address"] == address and entry["mac"] != mac:
            return "address_conflict"
    return ""


def _trust_reason(state, fields):
    if not reserved_for(state, fields["sender_address"]):
        return ""
    if fields["port"] in state["trusted_ports"]:
        return ""
    return "untrusted_port"


def _claim_reason(state, fields):
    # Reaching the burst quota inside the half-open window is a flood.
    if claim_pressure(state, fields) >= state["limits"]["burst"]:
        return "flood"
    return ""


def _reject(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "reason": reason,
        # The failing stage has been entered and its verdict produced, so it
        # is reported as completed along with every earlier stage.
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "address": "",
        "mac": "",
        "port": "",
        "action": "",
        "bindings": 0,
        "lease": 0,
        "vlan": 0,
        "mode": "",
    }


def _observed(stage, reason, fields, state, mode):
    return {
        "state": "observed",
        "stage": stage,
        "reason": reason,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "address": fields["sender_address"],
        "mac": fields["sender_mac"],
        "port": fields["port"],
        "action": "observed",
        "bindings": len(state["bindings"]),
        "lease": 0,
        "vlan": state["vlan"],
        "mode": mode,
    }


def run_frame(document, frame, mode=DEFAULT_MODE):
    """Walk document, frame, binding, trust, claim and emit for one ARP frame."""
    if mode not in MODES:
        _fail()
    try:
        state = parse_segment(document)
    except (ValueError, TypeError):
        return _reject("document", "bad_document")
    try:
        fields = read_frame(frame)
    except (ValueError, TypeError):
        return _reject("frame", "bad_frame")
    reason = _frame_reason(state, fields)
    if reason:
        return _reject("frame", reason)
    gates = (
        ("binding", _binding_reason),
        ("trust", _trust_reason),
        ("claim", _claim_reason),
    )
    for stage, check in gates:
        reason = check(state, fields)
        if reason:
            if mode == "enforce":
                return _reject(stage, reason)
            return _observed(stage, reason, fields, state, mode)
    known = False
    for entry in state["bindings"]:
        if entry["address"] == fields["sender_address"]:
            known = True
    if not known and len(state["bindings"]) >= state["limits"]["max_bindings"]:
        return _reject("emit", "table_full")
    return {
        "state": "installed",
        "stage": "emit",
        "reason": "",
        "stages": list(STAGES),
        "address": fields["sender_address"],
        "mac": fields["sender_mac"],
        "port": fields["port"],
        "action": "refreshed" if known else "installed",
        "bindings": len(state["bindings"]) if known else len(state["bindings"]) + 1,
        "lease": state["limits"]["window"] * LEASE_FACTOR,
        "vlan": state["vlan"],
        "mode": mode,
    }
