"""WiFiBaseline — records what the radio environment looks like and reports what changed since.

Run it once to save a baseline of every access point in range (BSSID, SSID, channel, band, security, PMF, WPS, vendor,
hidden); run it again later — next week, after a change window, on every site visit — and it lists the differences:
a new access point announcing one of your network names (the first sign of an evil twin or an unregistered AP), new
networks, access points that disappeared, a weaker security setting, WPS switched on, a BSSID that now announces
another name. Listening only — nothing is sent."""
from __future__ import annotations

import asyncio
import json
from datetime import datetime, timezone

from . import __version__
from . import _core as core
from . import _wifi as wifi
from . import _wificap as cap

COLUMNS = [("change", "CHANGE"), ("ssid", "SSID"), ("bssid", "BSSID"), ("before", "BEFORE"), ("now", "NOW"), ("detail", "DETAIL")]
STRENGTH = {"Open": 0, "WEP": 0, "OWE": 1}


def strength(label: str, pmf: str) -> int:
    if label in STRENGTH:
        return STRENGTH[label]
    score = 2
    if "WPA3" in label or "SAE" in label:
        score = 4
    if "Enterprise" in label:
        score = 5 if "WPA3" in label else 4
    if "transition" in label:
        score = 3
    if label.startswith("WPA/") or label.startswith("WPA-"):
        score -= 1
    return score * 3 + {"off": 0, "optional": 1, "required": 2}.get(pmf, 0)


def snapshot(bss: dict) -> dict:
    return {b["bssid"]: {"ssid": b["ssid"], "hidden": b["hidden"], "channel": b["channel"], "band": b["band"],
                         "security": b["security"]["label"], "pmf": "" if b["security"]["open"] or b["security"]["wep"] else b["security"]["pmf"],
                         "wps": bool(b.get("wps")), "vendor": b.get("vendor", ""), "signal": b.get("signal")} for b in bss.values()}


def compare(old: dict, new: dict, ignore_channel: bool = False, flood: int = 15) -> tuple[list, list]:
    """-> (rows, findings as (check, title, severity, detail, evidence, fix, ssid, bssid))."""
    rows, out = [], []
    known_ssids = {v["ssid"] for v in old.values() if v["ssid"]}
    new_ssids = {v["ssid"] for v in new.values() if v["ssid"]}

    def row(change, ssid, bssid, before, now, detail=""):
        rows.append({"change": change, "ssid": ssid or "<hidden>", "bssid": bssid, "before": before, "now": now, "detail": detail})

    for bssid, n in sorted(new.items(), key=lambda kv: (kv[1]["ssid"] or "~", kv[0])):
        o = old.get(bssid)
        if o is None:
            if n["ssid"] in known_ssids:
                siblings = sorted(b for b, v in old.items() if v["ssid"] == n["ssid"])
                row("new AP, known SSID", n["ssid"], bssid, "", n["security"], "signal %s dBm, channel %s" % (n["signal"], n["channel"]))
                same_sec = any(old[s]["security"] == n["security"] for s in siblings)
                out.append(("baseline-new-ap-known-ssid", "New access point %s announces '%s'" % (bssid, n["ssid"]),
                            "high" if not same_sec else "medium",
                            "'%s' was announced only by %s in the baseline. The new access point (%s, channel %s, %s dBm%s) is either "
                            "a newly installed one or an impostor." % (n["ssid"], ", ".join(siblings[:5]), n["security"], n["channel"],
                                                                       n["signal"], "; different security!" if not same_sec else ""),
                            dict(n, bssid=bssid, baseline_bssids=siblings), "Confirm it is yours (controller inventory); if not, locate it.",
                            n["ssid"], bssid))
            else:
                row("new AP", n["ssid"], bssid, "", n["security"], "new network" if n["ssid"] and n["ssid"] not in known_ssids else "")
            continue
        if (o["ssid"] or "") != (n["ssid"] or "") and o["ssid"] and n["ssid"]:
            row("SSID changed", n["ssid"], bssid, o["ssid"], n["ssid"])
            out.append(("baseline-ssid-changed", "%s now announces '%s' (was '%s')" % (bssid, n["ssid"], o["ssid"]), "medium",
                        "The same BSSID announces a different network name than in the baseline.", dict(n, bssid=bssid, was=o["ssid"]),
                        "Check the change was intended.", n["ssid"], bssid))
        if o["security"] != n["security"] or (o.get("pmf") or "") != (n.get("pmf") or ""):
            weaker = strength(n["security"], n.get("pmf", "")) < strength(o["security"], o.get("pmf", ""))
            row("security changed", n["ssid"], bssid, "%s %s" % (o["security"], o.get("pmf") or ""), "%s %s" % (n["security"], n.get("pmf") or ""),
                "weaker" if weaker else "stronger")
            if weaker:
                out.append(("baseline-security-weaker", "'%s' (%s) security weakened: %s -> %s" % (
                    n["ssid"], bssid, "%s/PMF %s" % (o["security"], o.get("pmf") or "-"), "%s/PMF %s" % (n["security"], n.get("pmf") or "-")),
                    "high", "The access point announces weaker security than in the baseline — a configuration change or a "
                            "look-alike reusing the BSSID.", dict(n, bssid=bssid, was=o["security"], was_pmf=o.get("pmf")),
                    "Restore the configuration.", n["ssid"], bssid))
        if n["wps"] and not o["wps"]:
            row("WPS enabled", n["ssid"], bssid, "off", "on")
            out.append(("baseline-wps-enabled", "WPS switched on for '%s' (%s)" % (n["ssid"], bssid), "medium",
                        "WPS was not announced in the baseline.", dict(n, bssid=bssid), "Turn WPS off.", n["ssid"], bssid))
        if n["hidden"] != o["hidden"]:
            row("hidden changed", n["ssid"], bssid, "hidden" if o["hidden"] else "broadcast", "hidden" if n["hidden"] else "broadcast")
        if not ignore_channel and o["channel"] != n["channel"]:
            row("channel changed", n["ssid"], bssid, str(o["channel"]), str(n["channel"]))
    for bssid, o in sorted(old.items()):
        if bssid not in new:
            row("AP gone", o["ssid"], bssid, o["security"], "", "not heard in this capture")
    fresh = sorted(new_ssids - known_ssids)
    if len(fresh) > flood:
        out.append(("baseline-many-new-ssids", "%d new networks since the baseline" % len(fresh), "medium",
                    "So many new names at once is usually a beacon flood (fake access points) or a different place: %s ..." % ", ".join(fresh[:12]),
                    {"ssids": fresh}, "Check WiFiAttackDetect for a beacon flood; compare against the right site's baseline.", "", ""))
        fresh = []
    for ssid in fresh:
        aps = [b for b, v in new.items() if v["ssid"] == ssid]
        out.append(("baseline-new-ssid", "New network '%s'" % ssid, "low",
                    "Not in the baseline; announced by %s (%s)." % (", ".join(aps[:4]), new[aps[0]]["security"]),
                    {"ssid": ssid, "bssids": aps, "security": new[aps[0]]["security"]}, "Identify its owner.", ssid, aps[0]))
    gone = sorted(known_ssids - new_ssids)
    if gone:
        out.append(("baseline-ssid-gone", "%d network(s) from the baseline not heard: %s" % (len(gone), ", ".join(gone[:6])), "info",
                    "Out of range in this capture, or removed.", {"ssids": gone}, "", "", ""))
    return rows, out


async def run(args) -> int:
    if not (args.save or args.baseline):
        raise core.TargetError("use --save FILE to record a baseline, or --baseline FILE to compare against one")
    old = None
    if args.baseline:
        try:
            with open(args.baseline, encoding="utf-8") as fh:
                doc = json.load(fh)
            old = doc["aps"]
        except (OSError, ValueError, KeyError, TypeError) as e:
            raise core.TargetError("cannot read baseline %s: %s" % (args.baseline, e))
    try:
        frames, where = await asyncio.to_thread(cap.gather, args, "wifibaseline", core)
    except cap.CaptureError as e:
        raise core.TargetError(str(e))
    except (OSError, ValueError) as e:
        raise core.TargetError("cannot read %s: %s" % (args.pcap, e))
    bss = {k: b for k, b in wifi.bss_table(frames).items() if wifi.selected(b, args.ssid)}
    snap = snapshot(bss)
    report = core.Report("wifibaseline", __version__, targets=len(snap))
    if args.save:
        with open(args.save, "w", encoding="utf-8") as fh:
            json.dump({"tool": "wifibaseline", "version": __version__, "created": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                       "source": where, "aps": snap}, fh, indent=1, sort_keys=True)
        core.info("wifibaseline: %d access point(s) saved to %s" % (len(snap), args.save), args.quiet)
    if old is not None:
        if args.ssid:
            old = {k: v for k, v in old.items() if v.get("ssid") in args.ssid}
        rows, found = compare(old, snap, args.ignore_channel)
        report.results = rows
        for c, title, sev, detail, ev, fix, ssid, bssid in found:
            report.findings.append(core.Finding("%s (%s)" % (ssid or "<hidden>", bssid) if bssid else "baseline", None, c, title, sev, detail, ev, fix))
    else:
        report.results = [{"change": "saved", "ssid": v["ssid"] or "<hidden>", "bssid": k, "before": "", "now": v["security"],
                           "detail": "ch %s, %s GHz%s" % (v["channel"], v["band"], ", WPS" if v["wps"] else "")} for k, v in sorted(snap.items())]
    core.write_report(report, args, COLUMNS)
    return 0


def parser():
    p = core.base_parser("wifibaseline", "Saves a baseline of the access points in range and reports what changed since: new access "
                         "points announcing your SSIDs, new / vanished networks, weaker security, WPS switched on, renamed BSSIDs. "
                         "Listening only.", __version__,
                         epilog="examples:\n  sudo wifibaseline --monitor wlan0 --duration 180 --save hq-baseline.json\n"
                                "  sudo wifibaseline --monitor wlan0 --duration 180 --baseline hq-baseline.json -o changes.md\n"
                                "  wifibaseline --pcap today.pcap --baseline hq-baseline.json --save hq-today.json")
    g = p.add_argument_group("baseline")
    g.add_argument("--save", metavar="FILE", help="write the access points seen to FILE (JSON)")
    g.add_argument("--baseline", metavar="FILE", help="compare against a saved baseline")
    g.add_argument("--ignore-channel", action="store_true", help="do not list channel changes (controllers with automatic channel planning)")
    cap.add_capture_args(p, duration=120)
    p.set_defaults(no_targets_ok=True)
    return p


def main(argv=None) -> int:
    return core.main_wrapper(run, parser(), argv)
