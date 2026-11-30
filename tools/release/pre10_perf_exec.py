#!/usr/bin/env python3
"""Exec-only smoke adapter: production sources and smoke remain unchanged.

The explicit cdn-wss selector is required, never retried as ordinary WSS.
BOREAS_PERFGATE_CDN_ENDPOINT is the isolated proxy's literal IPv4:port.
An additional --cdn-endpoint flag is only used when the integrated boundary
explicitly requests it through BOREAS_PERFGATE_CDN_FLAG.
"""
import os
import sys

args = sys.argv[1:]
if len(args) >= 2 and args[:2] == ["daemon", "connect"]:
    if os.environ["BOREAS_NETNS_TRANSPORT"] == "cdn-wss":
        index = args.index("--connect") + 1
        endpoint = os.environ.get("BOREAS_PERFGATE_CDN_ENDPOINT", "192.0.2.3:8443")
        if endpoint != "192.0.2.3:8443":
            raise SystemExit("isolated gate requires its actual proxy endpoint 192.0.2.3:8443")
        args[index] = endpoint
        if os.environ.get("BOREAS_PERFGATE_CDN_FLAG") == "--cdn-endpoint":
            args.extend(["--cdn-endpoint", endpoint])
os.execv(os.environ["BOREAS_PERFGATE_BINARY"],
         [os.environ["BOREAS_PERFGATE_BINARY"], *args])
