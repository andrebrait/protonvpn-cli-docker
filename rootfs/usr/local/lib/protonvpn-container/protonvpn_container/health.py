"""Operational tunnel health: a bounded probe through the WireGuard interface, and the file Docker's healthcheck reads.

Run as `python3 -m protonvpn_container.health`: exit status 0 when the supervisor's file vouches for the tunnel.
"""

import ipaddress
import json
import os
import re
import sys
import time

TUNNEL = "proton0"
# An IPv4 HTTPS echo, asked only through the tunnel interface. It is not Proton's API: that refuses requests from VPN exits.
PROBE_URL = "https://1.1.1.1/cdn-cgi/trace"
BACKUP_URL = "https://8.8.8.8/"
PROBE_MAX_TIME = 5  # curl's own limit on the whole request
PROBE_TIMEOUT = 6  # the subprocess's: a second more, for curl to report its failure
PROBE_MAX_BYTES = 1024
HEALTH_FILE = "/run/protonvpn-container/health.json"
FRESH_FOR = 90  # allow the one-minute probe interval plus time for the next check to finish
REASON_MAX = 160


class ProbeError(Exception):
    """A failed probe; the message is a short reason fit for the WebUI."""


def _fetch(tool, url: str, *options: str) -> str:
    res = tool(
        "curl", "--interface", f"if!{TUNNEL}", "--ipv4", "--max-time", str(PROBE_MAX_TIME),
        "--max-filesize", str(PROBE_MAX_BYTES), "--noproxy", "*", "--fail", "--silent",
        "--show-error", *options, url, timeout=PROBE_TIMEOUT,
    )
    if res.rc != 0:
        lines = res.out.strip().splitlines() or [""]
        reason = next((line for line in reversed(lines) if line.startswith("curl: ")), lines[-1]).partition(" after ")[0]
        raise ProbeError(reason[:REASON_MAX] or f"curl exited with code {res.rc}")
    return res.out


def probe(tool, url: str = PROBE_URL) -> str:
    """The public IPv4 address Cloudflare saw through the tunnel."""
    addresses = [line.removeprefix("ip=") for line in _fetch(tool, url).splitlines() if line.startswith("ip=")]
    try:
        ip = ipaddress.IPv4Address(addresses[0]) if len(addresses) == 1 else None
    except ValueError:
        ip = None
    # Multicast counts as global for Python, and 0.0.0.0, loopback, link-local, private and shared ranges do not.
    if ip is None or not ip.is_global or ip.is_multicast:
        raise ProbeError("the IP echo did not return a public IPv4 address")
    return str(ip)


def probe_tunnel(tool) -> str:
    """Return the exit IP, or an empty string when only the independent HTTPS check passed."""
    try:
        return probe(tool)
    except ProbeError as primary_error:
        try:
            status = _fetch(tool, BACKUP_URL, "--head", "--output", "/dev/null", "--write-out", "%{http_code}")
            if not re.fullmatch(r"[23][0-9]{2}", status.strip()):
                raise ProbeError("the backup check did not return a successful HTTP status")
        except ProbeError as backup_error:
            raise ProbeError(f"Cloudflare: {primary_error!s:.70}; Google: {backup_error!s:.70}") from backup_error
    return ""


def write_health(path: str, healthy: bool, checked_at: float) -> None:
    tmp = f"{path}.tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump({"healthy": healthy, "checked_at": checked_at}, f)
    os.replace(tmp, path)


def is_healthy(path: str = HEALTH_FILE, clock=time.monotonic) -> bool:
    """True iff the file says healthy and was stamped 0 to FRESH_FOR seconds ago; anything doubtful is unhealthy.

    The stamp is on the monotonic clock, so a file left by an earlier boot reads as a time in the future.
    """
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
        healthy, checked_at = data["healthy"], data["checked_at"]
    except (OSError, ValueError, KeyError, TypeError):
        return False
    if healthy is not True or isinstance(checked_at, bool) or not isinstance(checked_at, (int, float)):
        return False
    return 0 <= clock() - checked_at <= FRESH_FOR


if __name__ == "__main__":
    sys.exit(0 if is_healthy() else 1)
