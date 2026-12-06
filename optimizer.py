#!/usr/bin/env python3
"""Optimizer for the free-vpn-anti-rkn fork.

Pipeline (testing machinery adapted from the free-proxy-airport generator v7.1):
  1. Enumerate the upstream list files via configs/counts.json and fetch every
     published plain-text node-link list (vless/vmess/ss/trojan/hy2 links).
  2. Parse every link into a mihomo proxy dict, dedupe by fingerprint.
  3. Benchmark all candidates with a real mihomo core: 3-round median delay
     tests, adaptive latency tiers (500/800/1000/1500 ms), then a 1 MB
     Cloudflare download speed test for the top-30 latency candidates.
  4. Keep the top 25 nodes by measured health score and write a Clash YAML
     subscription to docs/clash.yaml. If a run produces nothing usable, the
     previous published output is reused (degraded fallback).
"""
from __future__ import annotations

import base64
import gzip
import hashlib
import json
import os
import platform
import re
import shutil
import socket
import stat
import statistics
import subprocess
import sys
import tempfile
import time
import zipfile
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, quote, unquote, urlparse

import requests
import yaml


VERSION = "v1.0"
OUTPUT_PATH = Path("docs/clash.yaml")
UPSTREAM_RAW_BASE = "https://raw.githubusercontent.com/Hidashimora/free-vpn-anti-rkn/main"
FORK_RAW_BASE = "https://raw.githubusercontent.com/279924378/free-vpn-anti-rkn/main"
# Data sources in priority order: the original author's repo first (freshest
# lists). If it is unreachable or gets deleted, fall back to the list copies
# stored in the user's own fork, so the pipeline keeps working unattended.
SOURCE_BASES = (UPSTREAM_RAW_BASE, FORK_RAW_BASE)
TEST_URL = "http://www.gstatic.com/generate_204"
SOURCE_TIMEOUT = 25
LATENCY_TIMEOUT_MS = 5000
LATENCY_TEST_ROUNDS = 3
LATENCY_KEEP_TIERS_MS = (500, 800, 1000, 1500)
MIN_KEEP_NODES = 10
SPEED_TEST_URL = "https://speed.cloudflare.com/__down?bytes=1000000"
SPEED_TEST_MAX_CANDIDATES = 30
SPEED_TEST_TIMEOUT_S = 6
MIN_SPEED_KBPS = 200.0
MAX_OUTPUT_NODES = 25
MAX_RETRIES = 3
# ~10k unique candidates is an order of magnitude more than the reference
# project tested, so the default concurrency is raised from 24 to 64.
MAX_WORKERS = int(os.getenv("ANTI_RKN_MAX_WORKERS", "64"))
MAX_CANDIDATES = int(os.getenv("ANTI_RKN_MAX_CANDIDATES", "0"))

SUPPORTED_PROXY_TYPES = {
    "ss",
    "ssr",
    "vmess",
    "vless",
    "trojan",
    "hysteria",
    "hysteria2",
    "hy2",
    "tuic",
    "socks5",
    "http",
}

REQUIRED_GROUPS = (
    "AUTO-FAST",
    "HK-POOL",
    "JP-POOL",
    "US-POOL",
    "AI-POOL",
    "FALLBACK",
    "PROXY",
)

# scheme -> [parsed_ok, parse_failed]
PARSE_STATS: dict[str, list[int]] = {}
# real protocol -> count, for ss:// links recovered by content sniffing
RECOVERED_MISLABELED: dict[str, int] = {}


@dataclass
class ProxyMetric:
    proxy: dict[str, Any]
    latency: int
    region: str
    health_score: float
    success_rate: float = 1.0
    speed_kbps: float = 0.0


def fetch_text(url: str, retries: int = MAX_RETRIES) -> str:
    headers = {
        "User-Agent": f"anti-rkn-optimizer/{VERSION} (+https://github.com/)",
        "Accept": "text/plain, text/yaml, application/yaml, */*",
    }
    last_error: Exception | None = None
    for attempt in range(1, retries + 1):
        try:
            response = requests.get(url, headers=headers, timeout=SOURCE_TIMEOUT)
            response.raise_for_status()
            return response.content.decode("utf-8", errors="replace")
        except Exception as exc:
            last_error = exc
            if attempt < retries:
                time.sleep(2 * attempt)
    raise RuntimeError(f"failed to fetch {url}: {last_error}")


def maybe_base64_decode(text: str) -> str:
    compact = "".join(text.split())
    if not compact or len(compact) % 4 != 0:
        return text
    if not re.fullmatch(r"[A-Za-z0-9+/=]+", compact):
        return text
    try:
        decoded = base64.b64decode(compact, validate=True).decode("utf-8")
    except Exception:
        return text
    return decoded if "proxies:" in decoded or "://" in decoded else text


# --------------------------------------------------------------------------
# Node-link parsing (new in this project: the anti-rkn lists are plain-text
# share links, not Clash YAML feeds).
# --------------------------------------------------------------------------

def _b64_decode_text(data: str) -> str:
    """Decode standard or URL-safe base64 with missing padding tolerated."""
    compact = "".join(data.split())
    compact += "=" * (-len(compact) % 4)
    raw = base64.b64decode(compact, altchars=b"-_")
    return raw.decode("utf-8", errors="replace")


def _clean_name(raw: str, fallback: str) -> str:
    name = unquote(raw or "").strip()
    name = re.sub(r"[\x00-\x1f\x7f]", " ", name).strip()
    return name[:100] or fallback


def _query_params(query: str) -> dict[str, str]:
    params: dict[str, str] = {}
    for key, values in parse_qs(query, keep_blank_values=True).items():
        if values:
            params[key.lower()] = values[0]
    return params


def _truthy(value: str | None) -> bool:
    return (value or "").strip().lower() in {"1", "true", "yes"}


def _host_port(parsed: Any) -> tuple[str, int] | None:
    server = parsed.hostname
    if not server:
        return None
    try:
        port = parsed.port
    except ValueError:
        return None
    if not port or port <= 0 or port > 65535:
        return None
    return server, int(port)


def _userinfo(parsed: Any) -> str:
    """Full userinfo (auth) string, URL-decoded, ':'-joined when split."""
    user = unquote(parsed.username or "")
    if parsed.password is not None:
        return f"{user}:{unquote(parsed.password)}"
    return user


def _map_network(network: str) -> str | None:
    """Map share-link transport names to mihomo networks; None = unsupported."""
    network = (network or "tcp").lower()
    if network in {"", "raw"}:
        return "tcp"
    if network == "splithttp":
        return "xhttp"
    if network in {"tcp", "ws", "grpc", "http", "h2", "xhttp", "httpupgrade"}:
        return network
    return None


def _finish_transport(proxy: dict[str, Any], network: str, params: dict[str, str]) -> str:
    """Set proxy['network'], attach transport opts, return effective network."""
    effective = "ws" if network == "httpupgrade" else network
    proxy["network"] = effective
    _apply_network_opts(proxy, effective, params)
    if network == "httpupgrade":
        proxy.setdefault("ws-opts", {})["v2ray-http-upgrade"] = True
    return effective


def _apply_network_opts(proxy: dict[str, Any], network: str, params: dict[str, str]) -> None:
    if network == "ws":
        ws_opts: dict[str, Any] = {}
        if params.get("path"):
            ws_opts["path"] = params["path"]
        if params.get("host"):
            ws_opts["headers"] = {"Host": params["host"]}
        if ws_opts:
            proxy["ws-opts"] = ws_opts
    elif network == "grpc":
        if params.get("servicename"):
            proxy["grpc-opts"] = {"grpc-service-name": params["servicename"]}
    elif network == "http":
        http_opts: dict[str, Any] = {}
        if params.get("path"):
            http_opts["path"] = [params["path"]]
        if params.get("host"):
            http_opts["headers"] = {"Host": [params["host"]]}
        if http_opts:
            proxy["http-opts"] = http_opts
    elif network == "h2":
        h2_opts: dict[str, Any] = {}
        if params.get("path"):
            h2_opts["path"] = params["path"]
        if params.get("host"):
            h2_opts["host"] = [params["host"]]
        if h2_opts:
            proxy["h2-opts"] = h2_opts
    elif network == "xhttp":
        xhttp_opts: dict[str, Any] = {}
        if params.get("path"):
            xhttp_opts["path"] = params["path"]
        if params.get("host"):
            xhttp_opts["host"] = params["host"]
        if params.get("mode"):
            xhttp_opts["mode"] = params["mode"]
        if xhttp_opts:
            proxy["xhttp-opts"] = xhttp_opts


def parse_vless(link: str) -> dict[str, Any] | None:
    parsed = urlparse(link)
    host_port = _host_port(parsed)
    uuid = unquote(parsed.username or "")
    if not host_port or not uuid:
        return None
    server, port = host_port
    params = _query_params(parsed.query)
    network = _map_network(params.get("type") or "tcp")
    if network is None:
        return None  # transport mihomo cannot speak (kcp, quic, garbage, ...)
    proxy: dict[str, Any] = {
        "name": _clean_name(parsed.fragment, f"VLESS-{server}-{port}"),
        "type": "vless",
        "server": server,
        "port": port,
        "uuid": uuid,
        "udp": True,
    }
    security = (params.get("security") or "none").lower()
    if security in {"tls", "reality"}:
        proxy["tls"] = True
    sni = params.get("sni") or params.get("servername")
    if sni:
        proxy["servername"] = sni
    if params.get("fp"):
        proxy["client-fingerprint"] = params["fp"]
    if security == "reality":
        public_key = params.get("pbk")
        if not public_key:
            return None  # a REALITY node without its public key can never work
        reality_opts: dict[str, Any] = {"public-key": public_key}
        if params.get("sid"):
            reality_opts["short-id"] = params["sid"]
        proxy["reality-opts"] = reality_opts
    flow = params.get("flow")
    if flow and network == "tcp":
        proxy["flow"] = flow
    if _truthy(params.get("allowinsecure")) or _truthy(params.get("insecure")):
        proxy["skip-cert-verify"] = True
    if params.get("alpn"):
        proxy["alpn"] = [item for item in params["alpn"].split(",") if item]
    _finish_transport(proxy, network, params)
    return proxy


def parse_vmess(link: str) -> dict[str, Any] | None:
    body = link.split("://", 1)[1] if "://" in link else link
    body = body.split("#", 1)[0].strip()
    data: dict[str, Any] | None = None
    try:
        candidate = json.loads(_b64_decode_text(body))
        if isinstance(candidate, dict):
            data = candidate
    except Exception:
        data = None
    if data is None:
        # Rare URL-style vmess://uuid@server:port?... form.
        if "@" not in body:
            return None
        parsed = urlparse(link)
        host_port = _host_port(parsed)
        uuid = unquote(parsed.username or "")
        if not host_port or not uuid:
            return None
        server, port = host_port
        params = _query_params(parsed.query)
        network = _map_network(params.get("type") or "tcp")
        if network is None:
            return None
        proxy_url: dict[str, Any] = {
            "name": _clean_name(parsed.fragment, f"VMESS-{server}-{port}"),
            "type": "vmess",
            "server": server,
            "port": port,
            "uuid": uuid,
            "alterId": 0,
            "cipher": "auto",
            "udp": True,
        }
        if (params.get("security") or "").lower() == "tls":
            proxy_url["tls"] = True
            if params.get("sni"):
                proxy_url["servername"] = params["sni"]
        _finish_transport(proxy_url, network, params)
        return proxy_url

    server = str(data.get("add", "")).strip()
    try:
        port = int(str(data.get("port", "")).strip())
    except Exception:
        return None
    uuid = str(data.get("id", "")).strip()
    if not server or not uuid or port <= 0 or port > 65535:
        return None
    network = _map_network(str(data.get("net", "tcp") or "tcp"))
    if network is None:
        return None  # mihomo has no vmess kcp/quic transport
    try:
        alter_id = int(str(data.get("aid", "0") or "0"))
    except Exception:
        alter_id = 0
    cipher = str(data.get("scy", "auto") or "auto").lower()
    if cipher not in {"auto", "aes-128-gcm", "chacha20-poly1305", "none"}:
        cipher = "auto"
    proxy: dict[str, Any] = {
        "name": _clean_name(str(data.get("ps", "")), f"VMESS-{server}-{port}"),
        "type": "vmess",
        "server": server,
        "port": port,
        "uuid": uuid,
        "alterId": alter_id,
        "cipher": cipher,
        "udp": True,
    }
    params: dict[str, str] = {}
    host = str(data.get("host", "") or "")
    path = str(data.get("path", "") or "")
    if host:
        params["host"] = host
    if path:
        params["path"] = path
    header_type = str(data.get("type", "") or "").lower()
    if network == "tcp" and header_type == "http":
        network = "http"
    if network == "grpc" and path:
        params["servicename"] = path
    if str(data.get("tls", "") or "").lower() == "tls":
        proxy["tls"] = True
        sni = str(data.get("sni", "") or "") or host
        if sni:
            proxy["servername"] = sni
    if data.get("fp"):
        proxy["client-fingerprint"] = str(data["fp"])
    alpn = str(data.get("alpn", "") or "")
    if alpn:
        proxy["alpn"] = [item for item in alpn.split(",") if item]
    _finish_transport(proxy, network, params)
    return proxy


def _split_host_port(text: str) -> tuple[str, int] | None:
    text = text.strip().rstrip("/")
    if text.startswith("["):
        end = text.find("]")
        if end < 0 or ":" not in text[end:]:
            return None
        server = text[1:end]
        port_text = text[end + 2:]
    else:
        if ":" not in text:
            return None
        server, port_text = text.rsplit(":", 1)
    try:
        port = int(port_text)
    except Exception:
        return None
    server = server.strip()
    if not server or port <= 0 or port > 65535:
        return None
    return server, port


def _apply_ss_plugin(proxy: dict[str, Any], query: str) -> None:
    plugin_value = _query_params(query).get("plugin")
    if not plugin_value:
        return
    parts = [part for part in plugin_value.split(";") if part != ""]
    if not parts:
        return
    plugin_name = parts[0].strip().lower()
    opts: dict[str, Any] = {}
    flags: set[str] = set()
    for part in parts[1:]:
        if "=" in part:
            key, value = part.split("=", 1)
            opts[key.strip().lower()] = value.strip()
        else:
            flags.add(part.strip().lower())
    if plugin_name in {"obfs-local", "simple-obfs", "obfs"}:
        plugin_opts: dict[str, Any] = {}
        if opts.get("obfs"):
            plugin_opts["mode"] = opts["obfs"]
        if opts.get("obfs-host"):
            plugin_opts["host"] = opts["obfs-host"]
        proxy["plugin"] = "obfs"
        if plugin_opts:
            proxy["plugin-opts"] = plugin_opts
    elif plugin_name == "v2ray-plugin":
        plugin_opts = {"mode": opts.get("mode", "websocket")}
        if opts.get("host"):
            plugin_opts["host"] = opts["host"]
        if opts.get("path"):
            plugin_opts["path"] = opts["path"]
        if "tls" in flags or _truthy(opts.get("tls")):
            plugin_opts["tls"] = True
        proxy["plugin"] = "v2ray-plugin"
        proxy["plugin-opts"] = plugin_opts


SS_CIPHERS = {
    "aes-128-gcm", "aes-192-gcm", "aes-256-gcm",
    "aes-128-cfb", "aes-192-cfb", "aes-256-cfb",
    "aes-128-ctr", "aes-192-ctr", "aes-256-ctr",
    "chacha20", "chacha20-ietf", "xchacha20",
    "chacha20-ietf-poly1305", "xchacha20-ietf-poly1305",
    "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm",
    "2022-blake3-chacha20-poly1305",
    "rc4-md5", "none",
}


def parse_ss(link: str) -> dict[str, Any] | None:
    body, _, fragment = link.split("://", 1)[1].partition("#")
    main, _, query = body.partition("?")
    # Some collectors percent-encode the base64 userinfo (%3D for '=' padding).
    main = unquote(main)
    method = ""
    password = ""
    host_port: tuple[str, int] | None = None
    if "@" in main:
        userinfo, hostport = main.rsplit("@", 1)
        host_port = _split_host_port(hostport)
        if ":" in userinfo:
            method, password = userinfo.split(":", 1)
            password = unquote(password)
        else:
            try:
                decoded = _b64_decode_text(userinfo)
            except Exception:
                return None
            if ":" not in decoded:
                return None
            method, password = decoded.split(":", 1)
    else:
        try:
            decoded = _b64_decode_text(main)
        except Exception:
            return None
        if "@" not in decoded:
            return None
        credentials, hostport = decoded.rsplit("@", 1)
        host_port = _split_host_port(hostport)
        if ":" not in credentials:
            return None
        method, password = credentials.split(":", 1)
    if not host_port or not method:
        return None
    server, port = host_port
    cipher = method.strip().lower()
    if cipher == "null":
        cipher = "none"
    if cipher not in SS_CIPHERS:
        # Unknown/garbled cipher (often a mis-decoded userinfo): mihomo would
        # refuse the whole config, so drop the node here.
        return None
    proxy: dict[str, Any] = {
        "name": _clean_name(fragment, f"SS-{server}-{port}"),
        "type": "ss",
        "server": server,
        "port": port,
        "cipher": cipher,
        "password": password,
        "udp": True,
    }
    _apply_ss_plugin(proxy, query)
    return proxy


def parse_trojan(link: str) -> dict[str, Any] | None:
    parsed = urlparse(link)
    host_port = _host_port(parsed)
    password = _userinfo(parsed)
    if not host_port or not password:
        return None
    server, port = host_port
    params = _query_params(parsed.query)
    network = _map_network(params.get("type") or "tcp")
    if network is None:
        return None
    proxy: dict[str, Any] = {
        "name": _clean_name(parsed.fragment, f"TROJAN-{server}-{port}"),
        "type": "trojan",
        "server": server,
        "port": port,
        "password": password,
        "udp": True,
    }
    sni = params.get("sni") or params.get("peer")
    if sni:
        proxy["sni"] = sni
    if _truthy(params.get("allowinsecure")) or _truthy(params.get("insecure")):
        proxy["skip-cert-verify"] = True
    if params.get("fp"):
        proxy["client-fingerprint"] = params["fp"]
    if params.get("alpn"):
        proxy["alpn"] = [item for item in params["alpn"].split(",") if item]
    _finish_transport(proxy, network, params)
    return proxy


def parse_hy2(link: str) -> dict[str, Any] | None:
    parsed = urlparse(link)
    host_port = _host_port(parsed)
    auth = _userinfo(parsed)
    if not host_port or not auth:
        return None
    server, port = host_port
    params = _query_params(parsed.query)
    proxy: dict[str, Any] = {
        "name": _clean_name(parsed.fragment, f"HY2-{server}-{port}"),
        "type": "hysteria2",
        "server": server,
        "port": port,
        "password": auth,
        "udp": True,
    }
    if params.get("sni"):
        proxy["sni"] = params["sni"]
    if _truthy(params.get("insecure")):
        proxy["skip-cert-verify"] = True
    if params.get("obfs"):
        proxy["obfs"] = params["obfs"]
    if params.get("obfs-password"):
        proxy["obfs-password"] = params["obfs-password"]
    if params.get("mport"):
        proxy["ports"] = params["mport"]
    if params.get("alpn"):
        proxy["alpn"] = [item for item in params["alpn"].split(",") if item]
    return proxy


def parse_hysteria(link: str) -> dict[str, Any] | None:
    parsed = urlparse(link)
    host_port = _host_port(parsed)
    if not host_port:
        return None
    server, port = host_port
    params = _query_params(parsed.query)
    proxy: dict[str, Any] = {
        "name": _clean_name(parsed.fragment, f"HY1-{server}-{port}"),
        "type": "hysteria",
        "server": server,
        "port": port,
        "udp": True,
    }
    if params.get("auth"):
        proxy["auth-str"] = params["auth"]
    sni = params.get("peer") or params.get("sni")
    if sni:
        proxy["sni"] = sni
    if _truthy(params.get("insecure")):
        proxy["skip-cert-verify"] = True
    if params.get("obfs"):
        proxy["obfs"] = params["obfs"]
    if params.get("upmbps"):
        proxy["up"] = f"{params['upmbps']} Mbps"
    if params.get("downmbps"):
        proxy["down"] = f"{params['downmbps']} Mbps"
    if params.get("alpn"):
        proxy["alpn"] = [item for item in params["alpn"].split(",") if item]
    return proxy


LINK_PARSERS = {
    "vless": parse_vless,
    "vmess": parse_vmess,
    "ss": parse_ss,
    "trojan": parse_trojan,
    "hy2": parse_hy2,
    "hysteria2": parse_hy2,
    "hysteria": parse_hysteria,
}


def _recover_mislabeled_ss(link: str) -> dict[str, Any] | None:
    """Some collectors ship vmess/vless links mislabeled with an ss:// scheme.

    Sniff the payload: a base64 vmess JSON body, or a uuid@host body with
    vless-style query params (security=/pbk=/encryption=).
    """
    rest = link.split("://", 1)[1]
    head = rest.split("#", 1)[0].split("?", 1)[0]
    query = rest.split("?", 1)[1].split("#", 1)[0] if "?" in rest else ""
    if "@" not in head and not query:
        try:
            data = json.loads(_b64_decode_text(head))
        except Exception:
            data = None
        if isinstance(data, dict) and data.get("add") and data.get("id"):
            proxy = parse_vmess("vmess://" + rest)
            if proxy:
                RECOVERED_MISLABELED["vmess"] = RECOVERED_MISLABELED.get("vmess", 0) + 1
            return proxy
    lowered = query.lower()
    if "security=" in lowered or "pbk=" in lowered or "encryption=" in lowered:
        proxy = parse_vless("vless://" + rest)
        if proxy:
            RECOVERED_MISLABELED["vless"] = RECOVERED_MISLABELED.get("vless", 0) + 1
        return proxy
    return None


def parse_link(link: str) -> dict[str, Any] | None:
    scheme = link.split("://", 1)[0].lower() if "://" in link else ""
    stats = PARSE_STATS.setdefault(scheme, [0, 0])
    parser = LINK_PARSERS.get(scheme)
    if parser is None:
        stats[1] += 1
        return None
    try:
        proxy = parser(link)
    except Exception:
        proxy = None
    if proxy is None and scheme == "ss":
        try:
            proxy = _recover_mislabeled_ss(link)
        except Exception:
            proxy = None
    if proxy is None:
        stats[1] += 1
        return None
    stats[0] += 1
    return proxy


def extract_links(text: str) -> list[str]:
    decoded = maybe_base64_decode(text)
    links: list[str] = []
    for line in decoded.splitlines():
        # Some lists were scraped from HTML pages and carry &amp; separators.
        candidate = line.strip().replace("&amp;", "&")
        if not candidate or candidate.startswith("#"):
            continue
        if "://" in candidate:
            links.append(candidate)
    return links


# --------------------------------------------------------------------------
# Collection: enumerate upstream lists dynamically from configs/counts.json
# --------------------------------------------------------------------------

def _list_key_order(key: str) -> list[int]:
    parts: list[int] = []
    for part in key.split("."):
        try:
            parts.append(int(part))
        except ValueError:
            parts.append(0)
    return parts


def _fetch_counts() -> tuple[str, dict[str, Any]]:
    last_exc: Exception | None = None
    for base in SOURCE_BASES:
        try:
            counts = json.loads(fetch_text(f"{base}/configs/counts.json"))
            if not isinstance(counts, dict):
                raise RuntimeError("counts.json did not contain a JSON object")
            return base, counts
        except Exception as exc:
            last_exc = exc
            print(f"[WARN] counts.json fetch failed base={base} error={exc}")
    raise RuntimeError(f"counts.json unreachable from all sources: {last_exc}")


def collect_proxies() -> tuple[int, list[dict[str, Any]]]:
    active_base, counts = _fetch_counts()
    if active_base != UPSTREAM_RAW_BASE:
        print(f"[INFO] upstream unavailable, using fallback source base={active_base}")
    keys = sorted(
        (key for key in counts if key != "totalUnique"),
        key=_list_key_order,
    )
    print(f"[INFO] source publishes {len(keys)} lists, totalUnique={counts.get('totalUnique')}")

    collected: list[dict[str, Any]] = []
    total_links = 0
    for key in keys:
        text: str | None = None
        for base in (active_base, *(b for b in SOURCE_BASES if b != active_base)):
            try:
                text = fetch_text(f"{base}/configs/{key}.txt")
                break
            except Exception as exc:
                print(f"[WARN] list={key} fetch failed base={base} error={exc}")
        if text is None:
            continue
        links = extract_links(text)
        total_links += len(links)
        parsed_here = 0
        for link in links:
            proxy = parse_link(link)
            if proxy:
                collected.append(proxy)
                parsed_here += 1
        print(f"[OK] list={key} links={len(links)} parsed={parsed_here}")

    for scheme in sorted(PARSE_STATS):
        ok, failed = PARSE_STATS[scheme]
        print(f"[PARSE] scheme={scheme or '?'} ok={ok} failed={failed}")
    if RECOVERED_MISLABELED:
        print(f"[PARSE] recovered_mislabeled_ss={dict(RECOVERED_MISLABELED)}")

    sanitized = sanitize_and_deduplicate(collected)
    print(f"[INFO] raw_parsed={len(collected)} unique_after_dedupe={len(sanitized)}")
    if MAX_CANDIDATES > 0 and len(sanitized) > MAX_CANDIDATES:
        print(f"[WARN] limiting candidates from {len(sanitized)} to {MAX_CANDIDATES}")
        sanitized = sanitized[:MAX_CANDIDATES]
    return total_links, sanitized


def unique_ordered(items: list[str]) -> list[str]:
    seen: set[str] = set()
    result: list[str] = []
    for item in items:
        if item not in seen:
            seen.add(item)
            result.append(item)
    return result


def sanitize_and_deduplicate(proxies: list[dict[str, Any]]) -> list[dict[str, Any]]:
    seen_fingerprints: set[str] = set()
    seen_names: set[str] = set()
    result: list[dict[str, Any]] = []

    for index, raw in enumerate(proxies, start=1):
        proxy = normalize_proxy(raw, index)
        if not proxy:
            continue

        fingerprint = proxy_fingerprint(proxy)
        if fingerprint in seen_fingerprints:
            continue
        seen_fingerprints.add(fingerprint)

        base_name = str(proxy["name"]).strip() or f"node-{index}"
        name = base_name
        suffix = 2
        while name in seen_names:
            name = f"{base_name}-{suffix}"
            suffix += 1
        proxy["name"] = name
        seen_names.add(name)
        result.append(proxy)
    return result


def normalize_proxy(raw: dict[str, Any], index: int) -> dict[str, Any] | None:
    proxy = {key: value for key, value in raw.items() if value is not None}
    proxy_type = str(proxy.get("type", "")).lower().strip()
    if proxy_type not in SUPPORTED_PROXY_TYPES:
        return None

    if proxy_type == "hy2":
        proxy_type = "hysteria2"
    proxy["type"] = proxy_type

    name = str(proxy.get("name", "")).strip() or f"node-{index}"
    server = str(proxy.get("server", "")).strip()
    if not server:
        return None

    try:
        port = int(proxy.get("port"))
    except Exception:
        return None
    if port <= 0 or port > 65535:
        return None

    proxy["name"] = name
    proxy["server"] = server
    proxy["port"] = port
    return proxy


def proxy_fingerprint(proxy: dict[str, Any]) -> str:
    important = {
        "type": proxy.get("type"),
        "server": proxy.get("server"),
        "port": proxy.get("port"),
        "uuid": proxy.get("uuid"),
        "password": proxy.get("password"),
        "cipher": proxy.get("cipher"),
        "network": proxy.get("network"),
    }
    payload = json.dumps(important, sort_keys=True, ensure_ascii=True)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def find_or_install_mihomo() -> Path:
    for name in ("mihomo", "clash-meta", "clash"):
        found = shutil.which(name)
        if found:
            print(f"[OK] using proxy engine: {found}")
            return Path(found)

    install_dir = Path(tempfile.gettempdir()) / "anti-rkn-optimizer-mihomo"
    install_dir.mkdir(parents=True, exist_ok=True)
    binary = install_dir / ("mihomo.exe" if os.name == "nt" else "mihomo")
    if binary.exists():
        print(f"[OK] using cached proxy engine: {binary}")
        return binary

    url = select_mihomo_asset()
    print(f"[INFO] downloading proxy engine: {url}")
    archive = download_file(url, install_dir)
    extracted = extract_mihomo_binary(archive, install_dir)
    extracted.chmod(extracted.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    if extracted != binary:
        shutil.copy2(extracted, binary)
        binary.chmod(binary.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return binary


def select_mihomo_asset() -> str:
    api_url = "https://api.github.com/repos/MetaCubeX/mihomo/releases/latest"
    data = requests.get(api_url, headers={"User-Agent": "anti-rkn-optimizer"}, timeout=SOURCE_TIMEOUT).json()
    assets = data.get("assets", [])
    system = platform.system().lower()
    machine = platform.machine().lower()

    if system == "darwin":
        os_token = "darwin"
    elif system == "linux":
        os_token = "linux"
    elif system == "windows":
        os_token = "windows"
    else:
        raise RuntimeError(f"unsupported OS for Mihomo download: {system}")

    if machine in {"x86_64", "amd64"}:
        arch_tokens = ["amd64-compatible", "amd64"]
    elif machine in {"arm64", "aarch64"}:
        arch_tokens = ["arm64"]
    else:
        raise RuntimeError(f"unsupported architecture for Mihomo download: {machine}")

    candidates: list[tuple[int, str]] = []
    for asset in assets:
        name = str(asset.get("name", "")).lower()
        download_url = str(asset.get("browser_download_url", ""))
        if not download_url:
            continue
        if os_token not in name:
            continue
        if not any(token in name for token in arch_tokens):
            continue
        if not (name.endswith(".gz") or name.endswith(".zip")):
            continue
        score = 0
        if "compatible" in name:
            score += 10
        if "go120" not in name:
            score += 2
        candidates.append((score, download_url))

    if not candidates:
        raise RuntimeError("no matching Mihomo release asset found")
    candidates.sort(reverse=True)
    return candidates[0][1]


def download_file(url: str, directory: Path) -> Path:
    target = directory / Path(url.split("?")[0]).name
    with requests.get(url, stream=True, timeout=SOURCE_TIMEOUT) as response:
        response.raise_for_status()
        with target.open("wb") as file:
            for chunk in response.iter_content(chunk_size=1024 * 512):
                if chunk:
                    file.write(chunk)
    return target


def extract_mihomo_binary(archive: Path, directory: Path) -> Path:
    if archive.suffix == ".gz" and not archive.name.endswith(".tar.gz"):
        target = directory / archive.name[:-3]
        with gzip.open(archive, "rb") as source, target.open("wb") as dest:
            shutil.copyfileobj(source, dest)
        return target

    if archive.suffix == ".zip":
        with zipfile.ZipFile(archive) as zipped:
            zipped.extractall(directory)
        for path in directory.rglob("*"):
            if path.is_file() and "mihomo" in path.name.lower():
                return path

    raise RuntimeError(f"unsupported Mihomo archive: {archive}")


# --------------------------------------------------------------------------
# Benchmark machinery (from generator v7.1, unchanged logic)
# --------------------------------------------------------------------------

def write_benchmark_config(path: Path, proxies: list[dict[str, Any]], controller_port: int) -> int:
    names = [str(proxy["name"]) for proxy in proxies]
    mixed_port = find_free_port()
    config = {
        "mixed-port": mixed_port,
        "allow-lan": False,
        "mode": "rule",
        "log-level": "warning",
        "external-controller": f"127.0.0.1:{controller_port}",
        "proxies": proxies,
        "proxy-groups": [
            {
                "name": "BENCHMARK",
                "type": "select",
                "proxies": names or ["DIRECT"],
            }
        ],
        "rules": ["MATCH,BENCHMARK"],
    }
    path.write_text(yaml.safe_dump(config, allow_unicode=True, sort_keys=False), encoding="utf-8")
    return mixed_port


def wait_for_controller(controller_url: str, process: subprocess.Popen[str]) -> None:
    for _ in range(60):
        if process.poll() is not None:
            raise RuntimeError("Mihomo exited before controller became ready")
        try:
            response = requests.get(f"{controller_url}/version", timeout=1)
            if response.status_code == 200:
                return
        except Exception:
            pass
        time.sleep(0.5)
    raise RuntimeError("Mihomo controller did not become ready")


def _drop_config_invalid_proxies(
    engine: Path,
    temp_dir: Path,
    config_path: Path,
    proxies: list[dict[str, Any]],
    controller_port: int,
) -> list[dict[str, Any]]:
    """Gate the benchmark run through `mihomo -t`.

    Mihomo refuses to start if ANY proxy entry is invalid, and with thousands
    of scraped candidates a few bad entries are inevitable. Iteratively drop
    the proxy named by the config-test error (0-based index) until the config
    validates, so one garbage node can never kill the whole run.
    """
    current = list(proxies)
    for _ in range(200):
        if not current:
            return current
        write_benchmark_config(config_path, current, controller_port)
        result = subprocess.run(
            [str(engine), "-t", "-d", str(temp_dir), "-f", str(config_path)],
            capture_output=True,
            text=True,
            timeout=180,
        )
        if result.returncode == 0:
            if len(current) != len(proxies):
                print(f"[INFO] config test passed after dropping {len(proxies) - len(current)} invalid proxies")
            return current
        output = result.stdout + result.stderr
        match = re.search(r"proxy (\d+):", output)
        if not match:
            raise RuntimeError(f"mihomo config test failed: {output.strip()[-400:]}")
        index = int(match.group(1))
        if index >= len(current):
            raise RuntimeError(f"mihomo config test reported out-of-range proxy index {index}")
        dropped = current.pop(index)
        print(
            "[WARN] dropping proxy mihomo rejects: "
            f"{dropped.get('name')} ({dropped.get('type')} {dropped.get('server')}:{dropped.get('port')})"
        )
    raise RuntimeError("too many invalid proxies; config test did not converge")


def benchmark_proxies(proxies: list[dict[str, Any]]) -> list[ProxyMetric]:
    if not proxies:
        return []

    engine = find_or_install_mihomo()
    with tempfile.TemporaryDirectory(prefix="anti-rkn-optimizer-") as temp_name:
        temp_dir = Path(temp_name)
        config_path = temp_dir / "benchmark.yaml"
        controller_port = find_free_port()
        controller_url = f"http://127.0.0.1:{controller_port}"
        proxies = _drop_config_invalid_proxies(engine, temp_dir, config_path, proxies, controller_port)
        if not proxies:
            return []
        mixed_port = write_benchmark_config(config_path, proxies, controller_port)

        process = subprocess.Popen(
            [str(engine), "-d", str(temp_dir), "-f", str(config_path)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            wait_for_controller(controller_url, process)
            metrics = run_delay_tests(controller_url, proxies)
            metrics = apply_latency_tiers(metrics)
            metrics = run_speed_tests(controller_url, mixed_port, metrics)
            metrics.sort(key=lambda item: item.health_score, reverse=True)
        finally:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
        return metrics


def run_delay_tests(controller_url: str, proxies: list[dict[str, Any]]) -> list[ProxyMetric]:
    workers = max(1, min(MAX_WORKERS, len(proxies)))
    metrics: list[ProxyMetric] = []
    with ThreadPoolExecutor(max_workers=workers) as executor:
        futures = {
            executor.submit(test_single_proxy, controller_url, proxy): proxy
            for proxy in proxies
        }
        for completed, future in enumerate(as_completed(futures), start=1):
            proxy = futures[future]
            try:
                metric = future.result()
            except Exception as exc:
                print(f"[DROP] {proxy.get('name')} failed: {exc}")
                continue
            if metric:
                metrics.append(metric)
            if completed % 500 == 0 or completed == len(futures):
                print(f"[INFO] tested {completed}/{len(futures)} kept={len(metrics)}")
    metrics.sort(key=lambda item: item.health_score, reverse=True)
    return metrics


def test_single_proxy(controller_url: str, proxy: dict[str, Any]) -> ProxyMetric | None:
    name = str(proxy["name"])
    url = (
        f"{controller_url}/proxies/{quote(name, safe='')}/delay"
        f"?timeout={LATENCY_TIMEOUT_MS}&url={quote(TEST_URL, safe='')}"
    )
    delays: list[int] = []
    for _ in range(LATENCY_TEST_ROUNDS):
        try:
            response = requests.get(url, timeout=(LATENCY_TIMEOUT_MS / 1000) + 3)
        except Exception:
            continue
        if response.status_code != 200:
            continue
        try:
            latency = int(response.json().get("delay", 0))
        except Exception:
            continue
        if 0 < latency <= LATENCY_TIMEOUT_MS:
            delays.append(latency)
    if not delays:
        return None
    latency = int(statistics.median(delays))
    success_rate = len(delays) / LATENCY_TEST_ROUNDS
    region = detect_region(name)
    score = health_score(name, latency, region, success_rate=success_rate)
    return ProxyMetric(
        proxy=proxy,
        latency=latency,
        region=region,
        health_score=score,
        success_rate=success_rate,
    )


def apply_latency_tiers(metrics: list[ProxyMetric]) -> list[ProxyMetric]:
    for tier in LATENCY_KEEP_TIERS_MS:
        kept = [item for item in metrics if item.latency <= tier]
        if len(kept) >= MIN_KEEP_NODES:
            print(f"[INFO] latency tier <={tier}ms kept={len(kept)}/{len(metrics)}")
            return kept
    print(f"[INFO] latency tiers exhausted; keeping all {len(metrics)} tested nodes")
    return metrics


def run_speed_tests(controller_url: str, mixed_port: int, metrics: list[ProxyMetric]) -> list[ProxyMetric]:
    if not metrics:
        return metrics
    ordered = sorted(metrics, key=lambda item: item.latency)
    candidates = ordered[:SPEED_TEST_MAX_CANDIDATES]
    proxy_url = f"http://127.0.0.1:{mixed_port}"
    for metric in candidates:
        name = str(metric.proxy["name"])
        try:
            requests.put(
                f"{controller_url}/proxies/BENCHMARK",
                json={"name": name},
                timeout=5,
            )
            start = time.perf_counter()
            downloaded = 0
            with requests.get(
                SPEED_TEST_URL,
                proxies={"http": proxy_url, "https": proxy_url},
                timeout=SPEED_TEST_TIMEOUT_S,
                stream=True,
            ) as response:
                if response.status_code != 200:
                    continue
                for chunk in response.iter_content(chunk_size=65536):
                    downloaded += len(chunk)
                    if time.perf_counter() - start > SPEED_TEST_TIMEOUT_S:
                        break
            elapsed = time.perf_counter() - start
            if downloaded > 0 and elapsed > 0:
                metric.speed_kbps = downloaded / elapsed / 1024.0
                metric.health_score = health_score(
                    name,
                    metric.latency,
                    metric.region,
                    success_rate=metric.success_rate,
                    speed_kbps=metric.speed_kbps,
                )
                print(f"[SPEED] {name} {metric.speed_kbps:.0f} KB/s")
        except Exception as exc:
            print(f"[SPEED] {name} failed: {exc}")
            continue
    tested = [item for item in candidates if item.speed_kbps > 0]
    fast = [item for item in tested if item.speed_kbps >= MIN_SPEED_KBPS]
    if len(fast) >= MIN_KEEP_NODES:
        print(f"[INFO] speed filter >={MIN_SPEED_KBPS} KB/s kept={len(fast)}")
        return fast
    if tested:
        print(f"[INFO] speed filter relaxed; keeping {len(tested)} speed-tested nodes")
        return tested
    return metrics


def detect_region(name: str) -> str:
    text = name.lower()
    patterns = {
        "HK": (
            "regex:\\bhk\\b",
            "hong kong",
            "\\u9999\\u6e2f",
            "\U0001f1ed\U0001f1f0",
        ),
        "JP": (
            "regex:\\bjp\\b",
            "japan",
            "\\u65e5\\u672c",
            "\U0001f1ef\U0001f1f5",
        ),
        "US": (
            "regex:\\bus\\b",
            "regex:\\busa\\b",
            "united states",
            "america",
            "\\u7f8e\\u56fd",
            "\\u7f8e\\u570b",
            "\U0001f1fa\U0001f1f8",
        ),
        "SG": (
            "regex:\\bsg\\b",
            "singapore",
            "\\u65b0\\u52a0\\u5761",
            "\U0001f1f8\U0001f1ec",
        ),
    }
    for region, tokens in patterns.items():
        for token in tokens:
            if token.startswith("regex:"):
                if re.search(token.removeprefix("regex:"), text):
                    return region
                continue
            if token.startswith("\\u"):
                token = token.encode("utf-8").decode("unicode_escape")
            if token in text:
                return region
    return "OTHER"


def region_bonus(region: str) -> int:
    if region in {"HK", "SG", "JP"}:
        return 3
    if region == "US":
        return 2
    return 1


def health_score(
    name: str,
    latency: int,
    region: str,
    success_rate: float = 1.0,
    speed_kbps: float = 0.0,
) -> float:
    latency_part = (1000.0 / max(latency, 1)) * 0.4
    speed_part = min(speed_kbps / 1000.0, 2.0) * 0.25
    return latency_part + success_rate * 0.25 + speed_part + region_bonus(region) * 0.1


def low_latency_pool(metrics: list[ProxyMetric]) -> list[str]:
    if not metrics:
        return ["DIRECT"]
    ordered = sorted(metrics, key=lambda item: (item.latency, -item.health_score))
    size = min(max(3, len(ordered) // 5), 30, len(ordered))
    return [item.proxy["name"] for item in ordered[:size]]


def names_for_region(metrics: list[ProxyMetric], region: str) -> list[str]:
    names = [item.proxy["name"] for item in metrics if item.region == region]
    if names:
        return names
    if metrics:
        return [item.proxy["name"] for item in metrics[: min(5, len(metrics))]]
    return ["DIRECT"]


def build_direct_fallback_metric() -> ProxyMetric:
    proxy = {"name": "DIRECT-FALLBACK", "type": "direct", "udp": True}
    return ProxyMetric(proxy=proxy, latency=LATENCY_TIMEOUT_MS, region="OTHER", health_score=0.0)


def load_existing_metrics() -> list[ProxyMetric]:
    if not OUTPUT_PATH.exists():
        return []
    try:
        data = yaml.safe_load(OUTPUT_PATH.read_text(encoding="utf-8"))
    except Exception:
        return []
    if not isinstance(data, dict) or not isinstance(data.get("proxies"), list):
        return []
    metrics: list[ProxyMetric] = []
    for proxy in data["proxies"]:
        if not isinstance(proxy, dict):
            continue
        name = str(proxy.get("name", ""))
        region = detect_region(name)
        metrics.append(
            ProxyMetric(
                proxy=dict(proxy),
                latency=LATENCY_TIMEOUT_MS,
                region=region,
                health_score=health_score(name, LATENCY_TIMEOUT_MS, region),
            )
        )
    return metrics


def build_config(metrics: list[ProxyMetric]) -> dict[str, Any]:
    if not metrics:
        metrics = [build_direct_fallback_metric()]

    proxies = [item.proxy for item in metrics]
    all_names = [item.proxy["name"] for item in metrics]
    hk_names = names_for_region(metrics, "HK")
    jp_names = names_for_region(metrics, "JP")
    us_names = names_for_region(metrics, "US")
    ai_names = low_latency_pool(metrics)

    return {
        "mixed-port": 7890,
        "allow-lan": True,
        "mode": "rule",
        "log-level": "info",
        "ipv6": True,
        "unified-delay": True,
        "tcp-concurrent": True,
        "global-client-fingerprint": "chrome",
        "generated-by": f"anti-rkn-optimizer-{VERSION}",
        "generated-at": datetime.now(timezone.utc).isoformat(),
        "proxies": proxies,
        "proxy-groups": [
            {
                "name": "AUTO-FAST",
                "type": "url-test",
                "proxies": all_names,
                "url": TEST_URL,
                "interval": 120,
            },
            {
                "name": "HK-POOL",
                "type": "url-test",
                "proxies": hk_names,
                "url": TEST_URL,
                "interval": 120,
            },
            {
                "name": "JP-POOL",
                "type": "url-test",
                "proxies": jp_names,
                "url": TEST_URL,
                "interval": 120,
            },
            {
                "name": "US-POOL",
                "type": "url-test",
                "proxies": us_names,
                "url": TEST_URL,
                "interval": 120,
            },
            {
                "name": "AI-POOL",
                "type": "url-test",
                "proxies": ai_names,
                "url": TEST_URL,
                "interval": 120,
            },
            {
                "name": "FALLBACK",
                "type": "fallback",
                "proxies": ["AUTO-FAST", "HK-POOL", "JP-POOL", "US-POOL"],
                "url": TEST_URL,
                "interval": 120,
            },
            {
                "name": "PROXY",
                "type": "select",
                "proxies": ["AUTO-FAST", "FALLBACK"],
            },
        ],
        "rules": [
            "DOMAIN-SUFFIX,openai.com,AI-POOL",
            "DOMAIN-SUFFIX,chatgpt.com,AI-POOL",
            "DOMAIN-SUFFIX,claude.ai,AI-POOL",
            "DOMAIN-SUFFIX,anthropic.com,AI-POOL",
            "GEOIP,CN,DIRECT",
            "MATCH,PROXY",
        ],
    }


def write_config(config: dict[str, Any]) -> None:
    OUTPUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT_PATH.write_text(
        yaml.safe_dump(config, allow_unicode=True, sort_keys=False),
        encoding="utf-8",
    )


def validate_config(config: dict[str, Any]) -> None:
    if not isinstance(config.get("proxies"), list) or not config["proxies"]:
        raise RuntimeError("generated config has no proxies")
    groups = config.get("proxy-groups", [])
    group_names = {group.get("name") for group in groups if isinstance(group, dict)}
    missing = [name for name in REQUIRED_GROUPS if name not in group_names]
    if missing:
        raise RuntimeError(f"generated config missing groups: {missing}")
    rules = config.get("rules", [])
    for rule in (
        "DOMAIN-SUFFIX,openai.com,AI-POOL",
        "DOMAIN-SUFFIX,chatgpt.com,AI-POOL",
        "DOMAIN-SUFFIX,claude.ai,AI-POOL",
        "DOMAIN-SUFFIX,anthropic.com,AI-POOL",
        "GEOIP,CN,DIRECT",
        "MATCH,PROXY",
    ):
        if rule not in rules:
            raise RuntimeError(f"generated config missing rule: {rule}")


def print_summary(total_nodes: int, candidates: int, metrics: list[ProxyMetric]) -> None:
    hk_count = sum(1 for item in metrics if item.region == "HK")
    jp_count = sum(1 for item in metrics if item.region == "JP")
    us_count = sum(1 for item in metrics if item.region == "US")
    avg_latency = round(sum(item.latency for item in metrics) / len(metrics), 2) if metrics else 0
    print(f"[SUMMARY] total_links={total_nodes}")
    print(f"[SUMMARY] unique_candidates={candidates}")
    print(f"[SUMMARY] passed_latency_test={len(metrics)}")
    print(f"[SUMMARY] region_HK={hk_count} region_JP={jp_count} region_US={us_count}")
    print(f"[SUMMARY] avg_latency_ms={avg_latency}")
    sped = [item.speed_kbps for item in metrics if item.speed_kbps > 0]
    avg_speed = round(sum(sped) / len(sped), 1) if sped else 0
    print(f"[SUMMARY] avg_speed_kbps={avg_speed}")
    print(f"[SUMMARY] output={OUTPUT_PATH}")


def main() -> None:
    total_links, candidates = collect_proxies()
    metrics: list[ProxyMetric] = []

    if candidates:
        try:
            metrics = benchmark_proxies(candidates)
        except Exception as exc:
            print(f"[WARN] real latency benchmark unavailable: {exc}")

    if not metrics:
        metrics = load_existing_metrics()
        if metrics:
            print("[WARN] no live nodes passed; reusing previous non-empty output as degraded fallback")

    if not metrics:
        metrics = [build_direct_fallback_metric()]
        print("[WARN] no live or previous nodes; using DIRECT-FALLBACK degraded config")

    metrics.sort(key=lambda item: item.health_score, reverse=True)
    if len(metrics) > MAX_OUTPUT_NODES:
        print(f"[INFO] capping output to top {MAX_OUTPUT_NODES} of {len(metrics)} nodes")
        metrics = metrics[:MAX_OUTPUT_NODES]
    config = build_config(metrics)
    validate_config(config)
    write_config(config)
    print_summary(total_links, len(candidates), metrics)


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        raise
