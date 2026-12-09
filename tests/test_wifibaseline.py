import json
import os

import pytest

from wifibaseline import cli

DATA = os.path.join(os.path.dirname(__file__), "data")


def ap(ssid, sec="WPA2-PSK", pmf="optional", ch=6, wps=False, hidden=False):
    return {"ssid": ssid, "hidden": hidden, "channel": ch, "band": "2.4", "security": sec, "pmf": pmf, "wps": wps, "vendor": "", "signal": -50}


def checks(found):
    return {f[0]: f for f in found}


def test_compare_changes():
    old = {"aa:00:00:00:00:01": ap("CORP"), "aa:00:00:00:00:02": ap("LAB", "WPA3-SAE", "required"), "aa:00:00:00:00:03": ap("OLD")}
    new = {"aa:00:00:00:00:01": ap("CORP", ch=11, wps=True), "aa:00:00:00:00:02": ap("LAB", "WPA2-PSK", "off"),
           "bb:00:00:00:00:09": ap("CORP", "Open", ""), "cc:00:00:00:00:01": ap("NEWNET")}
    rows, found = cli.compare(old, new)
    c = checks(found)
    assert c["baseline-new-ap-known-ssid"][2] == "high"                 # different security than the real CORP APs
    assert c["baseline-security-weaker"][7] == "aa:00:00:00:00:02"
    assert c["baseline-wps-enabled"][7] == "aa:00:00:00:00:01"
    assert c["baseline-new-ssid"][6] == "NEWNET"
    assert c["baseline-ssid-gone"][4]["ssids"] == ["OLD"]
    changes = {(r["change"], r["bssid"]) for r in rows}
    assert ("channel changed", "aa:00:00:00:00:01") in changes and ("AP gone", "aa:00:00:00:00:03") in changes
    rows, _ = cli.compare(old, new, ignore_channel=True)
    assert not [r for r in rows if r["change"] == "channel changed"]


def test_same_security_new_ap_is_medium_and_rename():
    old = {"aa:00:00:00:00:01": ap("CORP")}
    new = {"aa:00:00:00:00:01": ap("CORP2"), "aa:00:00:00:00:05": ap("CORP")}
    c = checks(cli.compare(old, new)[1])
    assert c["baseline-new-ap-known-ssid"][2] == "medium"
    assert c["baseline-ssid-changed"][4]["was"] == "CORP"


def test_stronger_is_not_a_finding():
    old = {"aa:00:00:00:00:01": ap("CORP", "WPA2-PSK", "off")}
    rows, found = cli.compare(old, {"aa:00:00:00:00:01": ap("CORP", "WPA3-SAE", "required")})
    assert found == [] and rows[0]["detail"] == "stronger"


def test_flood_grouped():
    new = {"aa:00:00:00:%02x:00" % i: ap("FREE-%d" % i) for i in range(20)}
    c = checks(cli.compare({}, new)[1])
    assert "baseline-many-new-ssids" in c and "baseline-new-ssid" not in c


def test_save_and_compare_pcaps(tmp_path):
    base = tmp_path / "b.json"
    assert cli.main(["--pcap", os.path.join(DATA, "wifi_lab.pcap"), "--save", str(base), "-q", "--format", "json"]) == 0
    doc = json.loads(base.read_text())
    assert doc["aps"]["02:00:00:00:94:00"]["security"] == "WPA3-SAE"
    out = tmp_path / "c.json"
    assert cli.main(["--pcap", os.path.join(DATA, "attacks.pcap"), "--baseline", str(base), "-o", str(out), "-q"]) == 0
    r = json.loads(out.read_text())
    twins = {f["evidence"]["bssid"]: f["severity"] for f in r["findings"] if f["check"] == "baseline-new-ap-known-ssid"}
    assert twins["00:11:22:33:44:03"] == "high" and "00:11:22:33:44:01" in twins
    assert any(f["check"] == "baseline-many-new-ssids" for f in r["findings"])


def test_errors(tmp_path):
    with pytest.raises(SystemExit):
        cli.main(["--pcap", os.path.join(DATA, "wifi_lab.pcap"), "-q"])
    (tmp_path / "x.json").write_text("[]")
    with pytest.raises(SystemExit):
        cli.main(["--pcap", os.path.join(DATA, "wifi_lab.pcap"), "--baseline", str(tmp_path / "x.json"), "-q"])
