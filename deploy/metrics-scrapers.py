# Copyright (C) 2026 Nethesis S.r.l.
# SPDX-License-Identifier: GPL-3.0-or-later

"""Read the monitoring allowlist used by Traefik and firewalld."""

import argparse
import ipaddress
import json
import os

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--json", action="store_true", help="format the list for Traefik YAML")
args = parser.parse_args()

configured = os.environ.get("METRICS_SCRAPER") or "2.119.67.169,24.144.77.240"
sources = []
for entry in configured.split(","):
    source = entry.strip()
    try:
        network = ipaddress.ip_network(source, strict=False)
    except ValueError:
        parser.error(f"invalid IP address or CIDR in METRICS_SCRAPER: {entry!r}")
    if "%" in source:
        parser.error(f"scoped address in METRICS_SCRAPER: {entry!r}")
    sources.append(str(network))

print(json.dumps(sources) if args.json else "\n".join(sources))
