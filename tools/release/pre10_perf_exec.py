#!/usr/bin/env python3
"""Exec-only smoke adapter: production sources and smoke remain unchanged.

The explicit CDN selector is required, never silently retried without it.
BOREAS_PERFGATE_CDN_ENDPOINT is the boundary CLI's endpoint argument (default
192.0.2.3:8443); the isolated fixture always routes to that proxy address.
"""
import os
import sys

args = sys.argv[1:]
if len(args) >= 2 and args[:2] == ["daemon", "connect"]:
    if os.environ["BOREAS_NETNS_TRANSPORT"] == "wss":
        index = args.index("--connect") + 1
        args[index] = "192.0.2.3:8443"
        args.extend(["--cdn-endpoint", os.environ.get("BOREAS_PERFGATE_CDN_ENDPOINT",
                                                     "192.0.2.3:8443")])
os.execv(os.environ["BOREAS_PERFGATE_BINARY"],
         [os.environ["BOREAS_PERFGATE_BINARY"], *args])
