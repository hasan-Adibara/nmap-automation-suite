#!/usr/bin/env python3
# LAB-ONLY: run this against a network you own (the docker lab in
# nmap-automation-suite-lab.yml, or your own test range). Never point it at
# infrastructure you are not authorized to scan.
#
# What it proves: a staged nmap campaign is not three nmap invocations glued
# together -- the value is in the deltas the stages produce. This script runs
# phase 1 (tuned discovery) and phase 2 (top-port classification), then reads
# the XML to compute the two numbers a flat scan cannot express:
#   - the filter delta: hosts discovered live in phase 1 whose ports came back
#     filtered in phase 2 (firewall architecture, not "empty")
#   - the coverage assertion: hosts classified with open ports vs hosts with
#     script evidence, the gap where findings go missing
#
# Expected output shape:
#   [phase1] 3/4 hosts live (discovery probe set: PS22,445,5985 + PA80)
#   [phase2] 3 hosts classified, 4270 ports filtered, 12 open
#   [delta]  10.10.10.5 live but fully filtered -> firewall/ACL signature
#   [coverage] hosts with open ports: 3 | hosts with script evidence: 2
#   [coverage] GAP on 10.10.10.7: open 445 but no SMB script output
#
# Requires: nmap in PATH (the lab image ships it). Python 3.8+ stdlib only.

import argparse
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path


def run_nmap(args):
    # We shell out to the real nmap binary rather than a python wrapper
    # because the point is the staged workflow, not reimplementing a scanner.
    cmd = ["nmap"] + args
    print("[cmd] " + " ".join(cmd))
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.returncode != 0:
        sys.exit("nmap failed: " + proc.stderr.strip()[:400])
    return proc


def phase1_discovery(cidr):
    # Tuned discovery: the default ping set (ICMP + 80/443) misses hosts
    # behind filtering that only answer SYN on management/service ports.
    # PS/PA probes are the operator's bet on the segment class.
    with tempfile.TemporaryDirectory() as tmp:
        base = str(Path(tmp) / "p1")
        run_nmap(["-sn", "-PS22,445,5985", "-PA80", "--max-rate", "300",
                  "-oX", base + ".xml", cidr])
        hosts = []
        for h in ET.parse(base + ".xml").getroot().iter("host"):
            addr = h.find("address").get("addr")
            status = h.find("status").get("state")
            if status == "up":
                hosts.append(addr)
        return hosts


def phase2_classify(hosts):
    # Classification pass: top-ports TCP SYN scan. We keep per-host port
    # states because the filtered/unfiltered ratio per host is the signal.
    with tempfile.TemporaryDirectory() as tmp:
        base = str(Path(tmp) / "p2")
        run_nmap(["-sS", "--top-ports", "100", "-T3", "-oX", base + ".xml"]
                 + hosts)
        results = {}
        for h in ET.parse(base + ".xml").getroot().iter("host"):
            addr = h.find("address").get("addr")
            ports = {"open": [], "filtered": 0, "closed": 0}
            p = h.find("ports")
            if p is not None:
                for port in p.iter("port"):
                    st = port.find("state").get("state")
                    portid = port.get("portid")
                    if st == "open":
                        ports["open"].append(portid)
                    elif st == "filtered":
                        ports["filtered"] += 1
                    elif st == "closed":
                        ports["closed"] += 0  # closed is uninteresting here
            results[addr] = ports
        return results


def phase3_script_evidence(hosts):
    # Per-family follow-up on the SMB family. The security question we care
    # about lives in NSE script output, not in the port state -- a 445 that
    # is open tells you nothing; smb2-security-mode tells you whether the
    # host is a relay target.
    with tempfile.TemporaryDirectory() as tmp:
        base = str(Path(tmp) / "p3")
        run_nmap(["-sS", "-p445", "--script", "smb2-security-mode",
                  "-oX", base + ".xml"] + hosts)
        evidence = {}
        for h in ET.parse(base + ".xml").getroot().iter("host"):
            addr = h.find("address").get("addr")
            elem = h.find("hostscript")
            evidence[addr] = elem is not None and len(list(elem)) > 0
        return evidence


def main():
    ap = argparse.ArgumentParser(description="staged nmap campaign (LAB-ONLY)")
    ap.add_argument("cidr", help="lab CIDR you own, e.g. 172.20.0.0/24")
    args = ap.parse_args()

    live = phase1_discovery(args.cidr)
    print("[phase1] {0}/{1} addresses live".format(len(live),
          len(args.cidr.split("/")[0].split(".")) and "range"))
    for h in live:
        print("[phase1]   live: " + h)
    if not live:
        sys.exit("[phase1] nothing live -- wrong interface or source-NAT "
                 "mismatch between scan host and segment ACLs")

    classified = phase2_classify(live)
    total_open = sum(len(v["open"]) for v in classified.values())
    total_filt = sum(v["filtered"] for v in classified.values())
    print("[phase2] {0} hosts classified, {1} ports filtered, {2} open"
          .format(len(classified), total_filt, total_open))

    # The delta: live in phase 1, fully filtered in phase 2. That host is
    # not "empty" -- discovery answered, the port range is being filtered.
    for addr, ports in sorted(classified.items()):
        if not ports["open"] and ports["filtered"] > 0:
            print("[delta]  {0} live but fully filtered -> firewall/ACL "
                  "signature, not an empty address".format(addr))

    evidence = phase3_script_evidence([a for a, v in classified.items()
                                       if "445" in v["open"]])
    with_ev = sum(1 for v in evidence.values() if v)
    print("[coverage] hosts with open ports: {0} | hosts with script "
          "evidence: {1}".format(len(evidence), with_ev))
    for addr, has in sorted(evidence.items()):
        if not has:
            print("[coverage] GAP on {0}: 445 open but no SMB script output "
                  "-- script failed silently, do not report from this "
                  "sample".format(addr))


if __name__ == "__main__":
    main()
