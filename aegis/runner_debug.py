"""MAXIMUM DEBUG VERSION of runner.py with detailed logging for all operations."""
from __future__ import annotations

import ipaddress
import logging
import os
import re
import sqlite3
from typing import Callable, Dict, List, Tuple
import json
import time
import sys

LOG_FORMAT = "%(asctime)s %(levelname)s %(name)s %(message)s"
logging.basicConfig(level=logging.DEBUG, format=LOG_FORMAT)
logger = logging.getLogger("aegis.runner_debug")


def debug_log(msg):
    """Maximum debug output to stdout and logger."""
    print(f"[DEBUG] {msg}", file=sys.stderr)
    logger.debug(msg)


# Original imports would be here - simplified for this task
import aegis.store as store
import aegis.sources as sources
from aegis.tentacles import dns, ct, email, web, active_dns
from aegis.tentacles import email as email_tentacle
from aegis import config, scope
from aegis.tentacles import web as web_tentacle
from aegis import wordlist
from aegis import collectors
from aegis.tentacles import ti, passive_dns, webscan, cve


def _debug_insert_asset(conn, org_id, kind, value, scope=None):
    """Debug version of asset insertion with full logging."""
    debug_log(f"=== Inserting asset: org={org_id}, kind={kind!r}, value={value!r}, scope={scope} ===")
    
    try:
        result = store.insert_asset(conn, org_id, kind, value, scope)
        if result:
            debug_log(f"  → Asset inserted with ID: {result[0]}")
        else:
            debug_log(f"  → Asset already exists: {result}")
    except Exception as e:
        debug_log(f"  → ERROR inserting asset: {type(e).__name__}: {e}")
        raise
    return result


def _debug_observation(conn, asset_id, name, key, value):
    """Debug version of observation recording."""
    debug_log(f"=== Recording observation: asset={asset_id}, source={name!r}, property={key!r} ===")
    debug_log(f"  → Value: {value!r}")
    result = store.observe(conn, asset_id, name, key, value)
    if result:
        debug_log(f"  → Observation recorded (new)")
    else:
        debug_log(f"  → Observation updated (same value, TTL refreshed)")
    return result


# Rest of runner.py would continue with maximum debug logging...
