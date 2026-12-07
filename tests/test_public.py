"""Public smoke tests for the ARP binding guard."""

from __future__ import annotations

import pytest

from arpshield import (
    STAGES,
    claim_pressure,
    parse_segment,
    profile,
    read_frame,
    run_frame,
)

GATEWAY = "10.20.0.1"
GW_MAC = "02:00:5e:00:53:01"
HOST_MAC = "02:00:5e:00:53:10"


def reservation(address=GATEWAY, mac=GW_MAC):
    return {"address": address, "mac": mac}


def binding(address="10.20.0.20", mac="02:00:5e:00:53:20", port="gi0/3"):
    return {"address": address, "mac": mac, "port": port}


def doc(vlan=30, network="10.20.0.0/24", gateway=GATEWAY, burst=3, window=8, cap=6,
        ports=None, reservations=None, bindings=None, limits=None):
    return {
        "segment": {"vlan": vlan, "network": network, "gateway": gateway},
        "limits": dict(
            {"burst": burst, "window": window, "max_bindings": cap}
            if limits is None
            else limits
        ),
        "trusted_ports": list(["gi0/1", "gi0/2"] if ports is None else ports),
        "reservations": list(
            [reservation(), reservation("10.20.0.10", HOST_MAC)]
            if reservations is None
            else reservations
        ),
        "bindings": list([binding()] if bindings is None else bindings),
    }


def frame(op="reply", sender_address="10.20.0.10", sender_mac=HOST_MAC,
          target_address="10.20.0.10", target_mac=HOST_MAC, gratuitous=True,
          port="gi0/1", timestamp=100, history=None):
    return {
        "op": op,
        "sender_address": sender_address,
        "sender_mac": sender_mac,
        "target_address": target_address,
        "target_mac": target_mac,
        "gratuitous": gratuitous,
        "port": port,
        "timestamp": timestamp,
        "history": list([] if history is None else history),
    }


def test_segment_document_bounds():
    prof = profile()
    assert prof["stages"] == list(STAGES)
    assert prof["max_bindings"] == 16 and prof["max_window"] == 60
    assert prof["lease_factor"] == 4 and prof["actions"] == ["installed", "refreshed", "observed"]
    state = parse_segment(doc())
    assert state["vlan"] == 30 and state["network"] == "10.20.0.0/24"
    assert state["gateway"] == GATEWAY
    assert state["limits"] == {"burst": 3, "window": 8, "max_bindings": 6}
    assert [entry["address"] for entry in state["reservations"]] == [GATEWAY, "10.20.0.10"]
    assert parse_segment(doc(vlan=4094))["vlan"] == 4094
    assert parse_segment(doc(network="10.20.0.0/16"))["network"] == "10.20.0.0/16"
    for broken in (
        doc(vlan=4095),
        doc(vlan=0),
        doc(network="10.20.0.0/12"),
        doc(network="10.20.0.0/31"),
        doc(gateway="10.21.0.1"),
        doc(reservations=[reservation("10.20.0.10", HOST_MAC)]),
        doc(reservations=[reservation(), reservation("10.20.0.10", "03:00:5e:00:53:10")]),
        doc(limits={"burst": 0, "window": 8, "max_bindings": 6}),
        doc(limits={"burst": 3, "window": 8, "max_bindings": 1}),
        doc(ports=["gi0/1", "gi0/1"]),
        doc(bindings=[binding(address=GATEWAY, mac="02:00:5e:00:53:77")]),
        dict(doc(), extra=1),
    ):
        with pytest.raises(ValueError):
            parse_segment(broken)


def test_frame_grammar():
    state = parse_segment(doc())
    fields = read_frame(frame())
    assert fields["op"] == "reply" and fields["timestamp"] == 100
    assert fields["history"] == [] and fields["target_mac"] == HOST_MAC
    ask = frame(op="request", target_mac="ff:ff:ff:ff:ff:ff", gratuitous=False)
    assert read_frame(ask)["target_mac"] == "ff:ff:ff:ff:ff:ff"
    for broken in (
        frame(op="request", target_mac="ff:ff:ff:ff:ff:ff", gratuitous=True),
        frame(op="reply", target_mac="ff:ff:ff:ff:ff:ff", gratuitous=False),
        frame(sender_mac="03:00:5e:00:53:10"),
        frame(sender_mac="02:00:5E:00:53:10"),
        frame(history=[50, 40]),
        frame(history=[120]),
        frame(timestamp=10, history=[11]),
        frame(port="gi9/1"),
        frame(port="gi0/99"),
        dict(frame(), extra=1),
    ):
        with pytest.raises(ValueError):
            read_frame(broken)
    out = run_frame(doc(), frame(op="request", target_mac="ff:ff:ff:ff:ff:ff", gratuitous=True))
    assert out["stage"] == "frame" and out["reason"] == "bad_frame"


def test_reserved_and_duplicate_bindings():
    assert run_frame(doc(), frame())["state"] == "installed"
    spoof = run_frame(doc(), frame(sender_mac="02:00:5e:00:53:66"))
    assert spoof["state"] == "rejected" and spoof["stage"] == "binding"
    assert spoof["reason"] == "reserved_conflict"
    gateway = run_frame(doc(), frame(sender_address=GATEWAY, target_address=GATEWAY,
                                     sender_mac="02:00:5e:00:53:66"))
    assert gateway["reason"] == "reserved_conflict"
    takeover = run_frame(doc(), frame(sender_address="10.20.0.20", target_address="10.20.0.20",
                                      sender_mac="02:00:5e:00:53:66", port="gi0/3"))
    assert takeover["reason"] == "address_conflict"
    refresh = run_frame(doc(), frame(sender_address="10.20.0.20", target_address="10.20.0.20",
                                      sender_mac="02:00:5e:00:53:20", port="gi0/3"))
    assert refresh["state"] == "installed" and refresh["action"] == "refreshed"
    duplicate = run_frame(doc(), frame(sender_address="10.20.0.30", target_address="10.20.0.30",
                                       sender_mac="02:00:5e:00:53:20", port="gi0/9"))
    assert duplicate["reason"] == "mac_duplicate"


def test_claim_window_and_burst_boundaries():
    state = parse_segment(doc())
    assert claim_pressure(state, read_frame(frame(history=[93, 96]))) == 2
    assert claim_pressure(state, read_frame(frame(history=[92]))) == 0
    assert claim_pressure(state, read_frame(frame(history=[93]))) == 1
    assert run_frame(doc(), frame(history=[92, 93, 95]))["state"] == "installed"
    flood = run_frame(doc(), frame(history=[93, 95, 97]))
    assert flood["state"] == "rejected" and flood["stage"] == "claim"
    assert flood["reason"] == "flood" and flood["stages"] == list(STAGES[:5])
    assert run_frame(doc(), frame(history=[90, 91]))["state"] == "installed"


def test_emit_fields_modes_and_capacity():
    out = run_frame(doc(), frame(history=[90]))
    assert out["state"] == "installed" and out["stages"] == list(STAGES)
    assert out["action"] == "installed" and out["bindings"] == 2
    assert out["lease"] == 32 and out["vlan"] == 30 and out["mode"] == "enforce"
    assert out["address"] == "10.20.0.10" and out["mac"] == HOST_MAC
    observed = run_frame(doc(), frame(sender_mac="02:00:5e:00:53:66"), mode="observe")
    assert observed["state"] == "observed" and observed["stage"] == "binding"
    assert observed["reason"] == "reserved_conflict" and observed["action"] == "observed"
    assert observed["address"] == "10.20.0.10" and observed["bindings"] == 1
    assert observed["lease"] == 0 and observed["vlan"] == 30
    room = doc(bindings=[
        binding("10.20.0.20", "02:00:5e:00:53:20", "gi0/3"),
        binding("10.20.0.21", "02:00:5e:00:53:21", "gi0/4"),
        binding("10.20.0.22", "02:00:5e:00:53:22", "gi0/5"),
        binding("10.20.0.23", "02:00:5e:00:53:23", "gi0/6"),
        binding("10.20.0.24", "02:00:5e:00:53:24", "gi0/7"),
        binding("10.20.0.25", "02:00:5e:00:53:25", "gi0/8"),
    ])
    full = run_frame(room, frame(sender_address="10.20.0.55", target_address="10.20.0.55",
                                 sender_mac="02:00:5e:00:53:55", port="gi0/4"))
    assert full["state"] == "rejected" and full["stage"] == "emit"
    assert full["reason"] == "table_full" and full["stages"] == list(STAGES)
    assert full["bindings"] == 0 and full["address"] == ""
    with pytest.raises(ValueError):
        run_frame(doc(), frame(), mode="audit")
