#!/usr/bin/env python3
"""Zero-dependency ADB diagnostic helper for MCP Remote Agent (v2.4.2+).

Produces compact, token-efficient summaries for high-noise Android commands:
  - devices : 1-line summary per attached device (model, Android ver, screen, battery, VPN)
  - net     : active interfaces, ip rules, compact dumpsys connectivity & Private DNS (~94% smaller)
  - ui      : uiautomator dump parsed into actionable nodes with center (x, y) (~95% smaller)
  - logcat  : filtered recent logcat excluding adbd echo & system spam, with burst folding
"""

from __future__ import annotations

import argparse
import os
import re
import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET
from typing import Any

_NOISE_TAGS_DEFAULT = ("SmartPower", "adbd")

_NET_AGENT_RE = re.compile(
    r"NetworkAgentInfo\{network\{(?P<net_id>\d+)\}.*?"
    r"ni\{(?P<ni>[^}]*)\}.*?"
    r"lp\{\{(?P<lp>.*?)\}\}",
    re.DOTALL,
)
_BOUNDS_RE = re.compile(r"\[(\d+),(\d+)\]\[(\d+),(\d+)\]")
_LOGCAT_PREFIX_RE = re.compile(
    r"^\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}(?:\.\d+)?\s+\d+\s+\d+\s+"
)


def find_adb() -> str:
    env_adb = os.environ.get("ADB_BIN", "").strip()
    if env_adb and os.path.exists(env_adb):
        return env_adb
    found = shutil.which("adb")
    if found:
        return found
    for cand in (
        "/opt/homebrew/bin/adb",
        "/usr/local/bin/adb",
        os.path.expanduser("~/Library/Android/sdk/platform-tools/adb"),
    ):
        if os.path.exists(cand):
            return cand
    return "adb"


def _run_adb(adb_bin: str, args: list[str], *, serial: str | None = None, timeout: int = 15) -> tuple[int, str, str]:
    cmd = [adb_bin]
    if serial:
        cmd.extend(["-s", serial])
    cmd.extend(args)
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, errors="replace")
        return proc.returncode, proc.stdout, proc.stderr
    except subprocess.TimeoutExpired:
        return 124, "", f"adb timed out after {timeout}s"
    except FileNotFoundError:
        return 127, "", f"adb binary not found: {adb_bin}"


def list_online_serials(adb_bin: str) -> list[dict[str, str]]:
    rc, out, err = _run_adb(adb_bin, ["devices", "-l"], timeout=8)
    if rc != 0:
        raise RuntimeError(err.strip() or out.strip() or f"adb devices failed (rc={rc})")
    devices: list[dict[str, str]] = []
    for line in out.splitlines():
        s = line.strip()
        if not s or s.startswith("List of devices") or s.startswith("*"):
            continue
        parts = s.split()
        if len(parts) < 2:
            continue
        serial, state = parts[0], parts[1]
        meta: dict[str, str] = {"serial": serial, "state": state}
        for tok in parts[2:]:
            if ":" in tok:
                k, v = tok.split(":", 1)
                meta[k] = v
        devices.append(meta)
    return devices


def _resolve_serial(adb_bin: str, requested: str | None) -> str:
    if requested:
        return requested
    devs = [d for d in list_online_serials(adb_bin) if d.get("state") == "device"]
    if not devs:
        raise RuntimeError("No online ADB devices attached.")
    if len(devs) == 1:
        return devs[0]["serial"]
    # Probe liveness when multiple devices are listed (skip stale/closed forwarded tunnels)
    for d in devs:
        rc, _, _ = _run_adb(adb_bin, ["shell", "true"], serial=d["serial"], timeout=2)
        if rc == 0:
            return d["serial"]
    return devs[0]["serial"]


# ---------------------------------------------------------------------------
# Pure Parsers (unit-testable offline)
# ---------------------------------------------------------------------------
def parse_connectivity_dump(raw: str) -> list[str]:
    """Extract compact 1-line summaries for each NetworkAgentInfo block."""
    results: list[str] = []
    for line in raw.splitlines():
        if "NetworkAgentInfo{" not in line:
            continue
        m_id = re.search(r"network\{(\d+)\}", line)
        net_id = m_id.group(1) if m_id else "?"
        m_ni = re.search(r"ni\{([^}]*)\}", line)
        ni = m_ni.group(1).strip() if m_ni else ""
        m_iface = re.search(r"InterfaceName:\s*(\S+)", line)
        iface = m_iface.group(1) if m_iface else "-"
        m_addrs = re.search(r"LinkAddresses:\s*\[([^\]]*)\]", line)
        addrs = m_addrs.group(1).strip() if m_addrs else ""
        m_dns = re.search(r"DnsAddresses:\s*\[([^\]]*)\]", line)
        dns = m_dns.group(1).strip() if m_dns else ""
        m_mtu = re.search(r"MTU:\s*(\d+)", line)
        mtu = m_mtu.group(1) if m_mtu else "0"
        validated = "VALIDATED" if "IS_VALIDATED" in line else "unvalidated"
        summary = f"net={net_id} iface={iface} ({ni}) [{validated}] mtu={mtu}"
        if addrs:
            summary += f" addrs=[{addrs}]"
        if dns:
            summary += f" dns=[{dns}]"
        results.append(summary)
    return results


def parse_ui_xml(xml_text: str, *, include_all: bool = False, max_nodes: int = 80) -> list[str]:
    """Parse uiautomator XML into compact actionable node lines with center (x, y)."""
    start = xml_text.find("<?xml")
    if start == -1:
        start = xml_text.find("<hierarchy")
    if start == -1:
        return []
    root = ET.fromstring(xml_text[start:])
    lines: list[str] = []
    total_matched = 0
    for elem in root.iter():
        if elem.tag != "node":
            continue
        text = (elem.attrib.get("text") or "").strip()
        desc = (elem.attrib.get("content-desc") or "").strip()
        res_id = (elem.attrib.get("resource-id") or "").strip()
        clickable = elem.attrib.get("clickable") == "true"
        checkable = elem.attrib.get("checkable") == "true"
        checked = elem.attrib.get("checked") == "true"
        bounds = elem.attrib.get("bounds") or ""

        if not include_all and not (text or desc or clickable or checkable):
            continue
        total_matched += 1
        if len(lines) >= max_nodes:
            continue

        coord = bounds
        m = _BOUNDS_RE.match(bounds)
        if m:
            x1, y1, x2, y2 = map(int, m.groups())
            coord = f"({(x1 + x2) // 2},{(y1 + y2) // 2}) {bounds}"

        flags: list[str] = []
        if clickable:
            flags.append("click")
        if checkable:
            flags.append("checked" if checked else "unchecked")
        flag_s = f"[{','.join(flags)}]" if flags else ""

        parts = [p for p in (coord, flag_s) if p]
        if text:
            t_short = text[:120] + ("..." if len(text) > 120 else "")
            parts.append(f"text={t_short!r}")
        if desc and desc != text:
            d_short = desc[:100] + ("..." if len(desc) > 100 else "")
            parts.append(f"desc={d_short!r}")
        if res_id:
            short_id = res_id.split("/")[-1]
            parts.append(f"id={short_id}")
        lines.append(" ".join(parts))

    if total_matched > max_nodes:
        lines.append(f"... ({total_matched - max_nodes} more nodes omitted; pass --max-nodes to expand)")
    return lines


def filter_and_fold_logcat(
    raw: str,
    *,
    grep: str | None = None,
    lines: int = 60,
    exclude_noise: bool = True,
) -> list[str]:
    """Filter adbd echo / system noise, apply optional grep, fold similar bursts, and tail N lines."""
    pat = re.compile(grep, re.IGNORECASE) if grep else None
    filtered: list[str] = []
    for raw_line in raw.splitlines():
        s = raw_line.rstrip()
        if not s:
            continue
        if exclude_noise and any(f" {tag}" in s or f"/{tag}" in s for tag in _NOISE_TAGS_DEFAULT):
            continue
        if pat and not pat.search(s):
            continue
        filtered.append(s)

    # Fold runs of >=4 consecutive logcat lines with identical payload after timestamp/pid/tid
    folded: list[str] = []
    i = 0
    n = len(filtered)
    while i < n:
        key = _LOGCAT_PREFIX_RE.sub("", filtered[i])
        j = i + 1
        while j < n and _LOGCAT_PREFIX_RE.sub("", filtered[j]) == key:
            j += 1
        run = j - i
        if run >= 4:
            folded.append(filtered[i])
            folded.append(f"... ({run - 2} similar logcat lines omitted)")
            folded.append(filtered[j - 1])
        else:
            folded.extend(filtered[i:j])
        i = j

    if lines > 0 and len(folded) > lines:
        return folded[-lines:]
    return folded


# ---------------------------------------------------------------------------
# Subcommand Handlers
# ---------------------------------------------------------------------------
def cmd_devices(adb_bin: str, _args: argparse.Namespace) -> int:
    devs = list_online_serials(adb_bin)
    if not devs:
        print("No ADB devices attached.")
        return 0
    for d in devs:
        serial = d["serial"]
        state = d["state"]
        if state != "device":
            print(f"{serial} | state={state}")
            continue
        probe = (
            'echo "market=$(getprop ro.product.marketname)|model=$(getprop ro.product.model)'
            '|ver=$(getprop ro.build.version.release)|size=$(wm size 2>/dev/null | tail -n1 | awk \'{print $NF}\')'
            '|bat=$(dumpsys battery 2>/dev/null | awk -F: \'/level:/{gsub(/ /,"",$2);print $2;exit}\')'
            '|tun=$(ip -o addr show up 2>/dev/null | awk \'$2 ~ /^tun[0-9]+$/ && !seen[$2]++ {print $2}\' | tr \'\\n\' \',\' | sed \'s/,$//\')"'
        )
        rc, out, err = _run_adb(adb_bin, ["shell", probe], serial=serial, timeout=8)
        if rc != 0:
            print(f"{serial} | state=device | probe_err={err.strip() or rc}")
            continue
        kv: dict[str, str] = {}
        for item in out.strip().split("|"):
            if "=" in item:
                k, v = item.split("=", 1)
                kv[k.strip()] = v.strip()
        name = kv.get("market") or kv.get("model") or d.get("model", "?")
        model = kv.get("model", "")
        label = f"{name} ({model})" if model and model != name else name
        tun = kv.get("tun") or "none"
        print(
            f"{serial} | {label} | Android {kv.get('ver', '?')} | "
            f"{kv.get('size', '?')} | bat={kv.get('bat', '?')}% | vpn={tun}"
        )
    return 0


def cmd_net(adb_bin: str, args: argparse.Namespace) -> int:
    serial = _resolve_serial(adb_bin, args.serial)
    script = (
        "echo '=== IFACES ==='\n"
        "ip -o addr show up 2>/dev/null | awk '$2 !~ /^(lo|dummy|ifb|rmnet_ipa)/ && ($3==\"inet\" || ($3==\"inet6\" && $6==\"global\")) {print $2, $3, $4}'\n"
        "echo '=== PRIVATE_DNS ==='\n"
        "echo \"mode=$(settings get global private_dns_mode 2>/dev/null) spec=$(settings get global private_dns_specifier 2>/dev/null)\"\n"
        "echo '=== IP_RULE ==='\n"
        "ip rule 2>/dev/null | head -n 25\n"
        "echo '=== CONNECTIVITY ==='\n"
        "dumpsys connectivity 2>/dev/null | grep -E 'Active default network|NetworkAgentInfo\\{'\n"
    )
    rc, out, err = _run_adb(adb_bin, ["shell", script], serial=serial, timeout=15)
    if rc != 0:
        print(f"[adb net failed rc={rc}] {err.strip()}", file=sys.stderr)
        return rc

    print(f"[device={serial}]")
    in_conn = False
    conn_buf: list[str] = []
    for line in out.splitlines():
        if line.strip() == "=== CONNECTIVITY ===":
            in_conn = True
            print("=== CONNECTIVITY (compact) ===")
            continue
        if in_conn:
            if "Active default network" in line:
                print(line.strip())
            else:
                conn_buf.append(line)
        else:
            print(line)
    for summary in parse_connectivity_dump("\n".join(conn_buf)):
        print(summary)
    return 0


def cmd_ui(adb_bin: str, args: argparse.Namespace) -> int:
    serial = _resolve_serial(adb_bin, args.serial)
    remote = "/data/local/tmp/mcp_ui.xml"
    script = (
        "dumpsys window 2>/dev/null | grep -E 'mCurrentFocus|mFocusedApp' | head -n 3\n"
        f"rm -f {remote} && uiautomator dump {remote} >/dev/null 2>&1 && cat {remote}\n"
    )
    rc, out, err = _run_adb(adb_bin, ["shell", script], serial=serial, timeout=18)
    if rc != 0:
        print(f"[adb ui failed rc={rc}] {err.strip()}", file=sys.stderr)
        return rc

    xml_idx = out.find("<?xml")
    header = out[:xml_idx].strip() if xml_idx != -1 else out.strip()
    print(f"[device={serial}]")
    if header:
        print(header)
    if xml_idx == -1:
        print("(no UI XML dumped — screen may be off or secured)")
        return 1

    nodes = parse_ui_xml(out[xml_idx:], include_all=args.all, max_nodes=args.max_nodes)
    print(f"=== UI NODES ({len(nodes)}) ===")
    for ln in nodes:
        print(ln)
    return 0


def cmd_logcat(adb_bin: str, args: argparse.Namespace) -> int:
    serial = _resolve_serial(adb_bin, args.serial)
    lc_args = ["logcat", "-d", "-v", "threadtime"]
    if args.pkg:
        rc_p, out_p, _ = _run_adb(adb_bin, ["shell", "pidof", args.pkg], serial=serial, timeout=6)
        pid = out_p.strip().split()[0] if rc_p == 0 and out_p.strip() else ""
        if pid:
            lc_args.extend(["--pid", pid])
    if args.level:
        lc_args.append(f"*:{args.level.upper()}")

    rc, out, err = _run_adb(adb_bin, lc_args, serial=serial, timeout=15)
    if rc != 0:
        print(f"[adb logcat failed rc={rc}] {err.strip()}", file=sys.stderr)
        return rc

    result = filter_and_fold_logcat(
        out,
        grep=args.grep,
        lines=args.lines,
        exclude_noise=not args.keep_noise,
    )
    print(f"[device={serial} | lines={len(result)}]")
    for ln in result:
        print(ln)
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Compact ADB diagnostic helper for MCP Remote Agent")
    sub = parser.add_subparsers(dest="cmd", required=True)

    sub.add_parser("devices", help="List online ADB devices with compact metadata")

    p_net = sub.add_parser("net", help="Compact network, VPN, DNS, and routing summary")
    p_net.add_argument("-s", "--serial", default=None)

    p_ui = sub.add_parser("ui", help="Dump UI hierarchy as compact clickable/text nodes")
    p_ui.add_argument("-s", "--serial", default=None)
    p_ui.add_argument("--all", action="store_true", help="Include non-clickable/empty nodes")
    p_ui.add_argument("--max-nodes", type=int, default=80)

    p_lc = sub.add_parser("logcat", help="Filtered and deduplicated recent logcat")
    p_lc.add_argument("-s", "--serial", default=None)
    p_lc.add_argument("--pkg", default=None, help="Filter by running package PID")
    p_lc.add_argument("--grep", default=None, help="Case-insensitive regex filter")
    p_lc.add_argument("--level", default=None, help="Logcat level (V/D/I/W/E/F)")
    p_lc.add_argument("--lines", type=int, default=60)
    p_lc.add_argument("--keep-noise", action="store_true", help="Keep adbd/SmartPower lines")

    args = parser.parse_args(argv)
    adb_bin = find_adb()
    try:
        if args.cmd == "devices":
            return cmd_devices(adb_bin, args)
        if args.cmd == "net":
            return cmd_net(adb_bin, args)
        if args.cmd == "ui":
            return cmd_ui(adb_bin, args)
        if args.cmd == "logcat":
            return cmd_logcat(adb_bin, args)
    except RuntimeError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
