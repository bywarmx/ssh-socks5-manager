#!/usr/bin/env python3
"""
Lightweight Clash/Mihomo External Controller HTTP + WebSocket bridge
for OpenClash PC (/var/www/html/socks-manager).
"""
import asyncio
import base64
import hashlib
import json
import os
import re
import signal
import subprocess
import sys
import time
from urllib.parse import parse_qs, unquote, urlparse

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.join(BASE_DIR, "data")
ROUTER_DB = os.path.join(DATA_DIR, "router.db.php")
TUNNELS_DB = os.path.join(DATA_DIR, "tunnels.db.php")
PING_DB = os.path.join(DATA_DIR, "ping_cache.db.php")
STATS_DB = os.path.join(DATA_DIR, "router_stats.db.php")
ROUTER_LOG = os.path.join(DATA_DIR, "log___router__.log.php")
BRIDGE_PID = os.path.join(DATA_DIR, "clash_bridge.pid")

WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
SCRIPT_MTIME = os.path.getmtime(__file__)
SHOULD_QUIT = False


def read_guarded_json(path, default=None):
    try:
        with open(path, "r", encoding="utf-8") as f:
            txt = f.read()
        nl = txt.find("\n")
        raw = txt[nl + 1 :] if nl != -1 else txt
        return json.loads(raw)
    except Exception:
        return default


def php_helper(code_args, detached=False):
    wrapped = f'require "{BASE_DIR}/lib.php"; try {{ {code_args} }} catch (Throwable $e) {{ if (function_exists("appendTunnelLog")) appendTunnelLog(SOCKS_ROUTER_ID, "Bridge error: " . $e->getMessage()); fwrite(STDERR, $e->getMessage() . "\\n"); exit(1); }}'
    cmd = ["php", "-r", wrapped]
    if detached:
        # Double-fork via setsid subshell so the background PHP worker is reparented to init (PPID=1)
        b64_w = base64.b64encode(wrapped.encode("utf-8")).decode("ascii")
        subprocess.run(
            ["/bin/sh", "-c", f'nohup php -r \'eval(base64_decode("{b64_w}"));\' >/dev/null 2>&1 < /dev/null &'],
            start_new_session=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        return ""
    res = subprocess.run(cmd, capture_output=True, text=True, timeout=25)
    if res.returncode != 0:
        raise RuntimeError(res.stderr.strip() or res.stdout.strip() or "PHP error")
    return res.stdout.strip()


async def php_helper_async(code_args):
    return await asyncio.to_thread(php_helper, code_args, False)


def target_label(target, tunnels_by_id, groups_by_id):
    if target == "direct":
        return "DIRECT"
    if target == "block":
        return "REJECT"
    if target in groups_by_id:
        return groups_by_id[target].get("name") or target
    if target in tunnels_by_id:
        return tunnels_by_id[target].get("name") or target
    return "DIRECT"


def build_proxies_payload():
    router = read_guarded_json(ROUTER_DB, {}) or {}
    tunnels = read_guarded_json(TUNNELS_DB, []) or []
    pings = read_guarded_json(PING_DB, {}) or {}
    if not isinstance(pings, dict):
        pings = {}

    t_by_id = {t["id"]: t for t in tunnels if "id" in t}
    groups = router.get("groups") or []
    g_by_id = {g["id"]: g for g in groups if "id" in g}

    now_iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())

    def mk_history(tid):
        p = pings.get(tid)
        if isinstance(p, dict) and p.get("ok") and p.get("latency_ms"):
            return [{"time": now_iso, "delay": int(p["latency_ms"])}]
        return []

    proxies = {}
    all_node_names = []
    node_entries = {}
    for t in tunnels:
        tid = t.get("id", "")
        name = t.get("name") or tid
        all_node_names.append(name)
        is_xray = t.get("type", "ssh") == "xray"
        ptype = (t.get("proto") or "Vless").capitalize() if is_xray else "Socks5"
        hist = mk_history(tid)
        node_entries[name] = {
            "name": name,
            "type": ptype,
            "udp": True,
            "alive": True,
            "history": hist,
            "xudp": is_xray,
        }

    group_names = []
    group_entries = {}
    for g in groups:
        gname = g.get("name") or g.get("id")
        group_names.append(gname)
        gtype = "LoadBalance" if g.get("type") == "load_balance" else "URLTest"
        mem_names = [t_by_id[mid].get("name") or mid for mid in (g.get("members") or []) if mid in t_by_id]
        if not mem_names:
            mem_names = ["DIRECT"]
        group_entries[gname] = {
            "name": gname,
            "type": gtype,
            "udp": True,
            "now": mem_names[0],
            "all": mem_names,
            "history": [],
        }

    # Sort groups: Failover first, DualNet/LoadBalance second, others after
    def group_rank(name):
        lo = name.lower()
        if "failover" in lo:
            return (0, lo)
        if "dual" in lo or "balance" in lo:
            return (1, lo)
        return (2, lo)

    group_names.sort(key=group_rank)

    selectable_options = ["DIRECT", "REJECT"] + group_names + all_node_names
    gt = router.get("global_target", "direct")
    global_now = target_label(gt, t_by_id, g_by_id)
    if global_now not in selectable_options:
        global_now = "DIRECT"

    global_display_name = "🌐 Global"
    proxies[global_display_name] = {
        "name": global_display_name,
        "type": "Selector",
        "udp": True,
        "now": global_now,
        "all": selectable_options,
        "history": [],
    }
    for gname in group_names:
        proxies[gname] = group_entries[gname]

    rule_names = []
    for r in router.get("rules") or []:
        if not r.get("enabled"):
            continue
        rname = (r.get("name") or r.get("id") or "").strip()
        if not rname or rname in proxies:
            continue
        rtgt = r.get("target", "direct")
        rnow = target_label(rtgt, t_by_id, g_by_id)
        rule_names.append(rname)
        proxies[rname] = {
            "name": rname,
            "type": "Selector",
            "udp": True,
            "now": rnow if rnow in selectable_options else "DIRECT",
            "all": selectable_options,
            "history": [],
        }

    proxies["DIRECT"] = {"name": "DIRECT", "type": "Direct", "udp": True, "history": []}
    proxies["REJECT"] = {"name": "REJECT", "type": "Reject", "udp": True, "history": []}
    for name in all_node_names:
        proxies[name] = node_entries[name]

    # GLOBAL determines display order in Yacd / Metacubexd (hidden so "🌐 Global" leads clean at position #1)
    proxies["GLOBAL"] = {
        "name": "GLOBAL",
        "type": "Selector",
        "hidden": True,
        "udp": True,
        "now": global_now,
        "all": [global_display_name] + group_names + rule_names + ["DIRECT", "REJECT"] + all_node_names,
        "history": [],
    }

    return {"proxies": proxies}


def build_rules_payload():
    router = read_guarded_json(ROUTER_DB, {}) or {}
    tunnels = read_guarded_json(TUNNELS_DB, []) or []
    t_by_id = {t["id"]: t for t in tunnels if "id" in t}
    g_by_id = {g["id"]: g for g in (router.get("groups") or []) if "id" in g}

    out = []
    for r in router.get("rules") or []:
        if not r.get("enabled"):
            continue
        tgt = target_label(r.get("target", "direct"), t_by_id, g_by_id)
        mt = r.get("match_type", "domain")
        for pat in (r.get("patterns") or [])[:40]:
            rtype = "DomainSuffix"
            payload = pat
            if mt == "clash" and "," in pat:
                k, v = pat.split(",", 1)
                k = k.strip().upper()
                payload = v.strip()
                rtype = {
                    "DOMAIN": "Domain",
                    "DOMAIN-SUFFIX": "DomainSuffix",
                    "DOMAIN-KEYWORD": "DomainKeyword",
                    "IP-CIDR": "IPCIDR",
                    "DST-PORT": "DstPort",
                }.get(k, "RuleSet")
            elif mt == "full":
                rtype = "Domain"
            elif mt == "keyword":
                rtype = "DomainKeyword"
            elif mt == "ip":
                rtype = "IPCIDR"
            out.append({"type": rtype, "payload": payload, "proxy": tgt})
    gt = target_label(router.get("global_target", "direct"), t_by_id, g_by_id)
    out.append({"type": "Match", "payload": "", "proxy": gt})
    return {"rules": out}


def match_rule_name(router, host):
    h = host.lower().strip("[]")
    if router.get("proxy_mode") == "direct":
        return "Direct", "Match"
    if router.get("proxy_mode") == "global":
        return "Global", "Match"
    for r in router.get("rules") or []:
        if not r.get("enabled"):
            continue
        mt = r.get("match_type", "domain")
        for pat in r.get("patterns") or []:
            if mt == "clash" and "," in pat:
                k, v = [x.strip() for x in pat.split(",", 1)]
                k = k.upper()
                vl = v.lower()
                if k == "DOMAIN" and h == vl:
                    return r.get("name") or pat, "Domain"
                if k == "DOMAIN-SUFFIX" and (h == vl or h.endswith("." + vl)):
                    return r.get("name") or pat, "DomainSuffix"
                if k == "DOMAIN-KEYWORD" and vl in h:
                    return r.get("name") or pat, "DomainKeyword"
            elif mt == "full" and h == pat.lower():
                return r.get("name") or pat, "Domain"
            elif mt == "keyword" and pat.lower() in h:
                return r.get("name") or pat, "DomainKeyword"
            elif mt == "domain" and (h == pat.lower() or h.endswith("." + pat.lower())):
                return r.get("name") or pat, "DomainSuffix"
    return "Match", "Match"


def build_connections_payload():
    stats = read_guarded_json(STATS_DB, {}) or {}
    up_total = int(stats.get("up_total") or 0)
    down_total = int(stats.get("down_total") or 0)
    router = read_guarded_json(ROUTER_DB, {}) or {}
    tunnels = read_guarded_json(TUNNELS_DB, []) or []
    t_by_id = {t["id"]: t for t in tunnels if "id" in t}
    conns = []
    if os.path.exists(ROUTER_LOG):
        try:
            with open(ROUTER_LOG, "r", encoding="utf-8", errors="ignore") as f:
                lines = f.readlines()[-200:]
            rx = re.compile(
                r"^\[[^\]]+\]\s+ROUTER:\s+(\d{4}/\d{2}/\d{2}\s+\d{2}:\d{2}:\d{2})(?:\.(\d+))?\s+from\s+(?:(tcp|udp):)?([^\s]+)\s+accepted\s+(?:(tcp|udp):|//)?([^\s]+):(\d+)\s+\[([^\]]+)\]",
                re.I,
            )
            for idx, ln in enumerate(reversed(lines)):
                m = rx.match(ln.strip())
                if not m:
                    continue
                dt_base = m.group(1)
                ms_part = (m.group(2) or "000")[:3].ljust(3, "0")
                client = m.group(4)
                proto = (m.group(5) or "tcp").lower()
                host = m.group(6).strip("[]")
                port = str(m.group(7))
                raw_tag = m.group(8)
                tag = raw_tag.split("->")[-1].strip()
                in_tag = raw_tag.split("->")[0].strip() if "->" in raw_tag else "socks-in"
                src_ip = client.rsplit(":", 1)[0].strip("[]") if ":" in client else client
                src_port = client.rsplit(":", 1)[-1] if ":" in client else "0"
                if tag.startswith("tun_"):
                    tid = tag[4:]
                    chain = [t_by_id.get(tid, {}).get("name") or tid]
                elif tag == "block":
                    chain = ["REJECT"]
                else:
                    chain = ["DIRECT"]

                rname, rtype = match_rule_name(router, host)
                is_ip = bool(re.match(r"^\d+\.\d+\.\d+\.\d+$", host))
                stable_id = hashlib.md5(f"{dt_base}.{ms_part}|{client}|{host}:{port}|{tag}".encode()).hexdigest()[:12]
                tz_off = time.strftime("%z") or "-0600"
                tz_iso = f"{tz_off[:3]}:{tz_off[3:]}" if len(tz_off) == 5 else "Z"
                start_iso = f"{dt_base.replace('/', '-').replace(' ', 'T')}.{ms_part}{tz_iso}"
                conns.append({
                    "id": stable_id,
                    "metadata": {
                        "network": proto,
                        "type": "HTTP" if "http" in in_tag else "SOCKS5",
                        "sourceIP": src_ip,
                        "destinationIP": host if is_ip else "",
                        "sourcePort": src_port,
                        "destinationPort": port,
                        "inboundIP": "127.0.0.1",
                        "inboundPort": str(router.get("socks_port") or 1070),
                        "inboundName": in_tag,
                        "inboundUser": "",
                        "host": "" if is_ip else host,
                        "dnsMode": "normal",
                        "uid": 0,
                        "process": "xray-router",
                        "processPath": "",
                        "specialProxy": "",
                        "specialRules": "",
                        "remoteDestination": f"{host}:{port}",
                        "sniffHost": "" if is_ip else host,
                    },
                    "upload": 0,
                    "download": 0,
                    "start": start_iso,
                    "chains": list(reversed(chain)),
                    "rule": rtype,
                    "rulePayload": rname,
                })
                if len(conns) >= 120:
                    break
        except Exception:
            pass
    return {
        "downloadTotal": down_total,
        "uploadTotal": up_total,
        "connections": conns,
        "memory": 0,
    }


def make_ws_frame(payload_str: str) -> bytes:
    data = payload_str.encode("utf-8")
    length = len(data)
    header = bytearray([0x81])
    if length <= 125:
        header.append(length)
    elif length <= 65535:
        header.append(126)
        header.extend(length.to_bytes(2, "big"))
    else:
        header.append(127)
        header.extend(length.to_bytes(8, "big"))
    return bytes(header) + data


async def send_http(writer, status, body_obj, content_type="application/json; charset=utf-8"):
    if isinstance(body_obj, (dict, list)):
        body = json.dumps(body_obj, ensure_ascii=False).encode("utf-8")
    elif isinstance(body_obj, str):
        body = body_obj.encode("utf-8")
    else:
        body = body_obj
    reason = {200: "OK", 204: "No Content", 400: "Bad Request", 401: "Unauthorized", 404: "Not Found", 500: "Internal Server Error"}.get(status, "OK")
    headers = [
        f"HTTP/1.1 {status} {reason}",
        f"Content-Type: {content_type}",
        f"Content-Length: {len(body)}",
        "Access-Control-Allow-Origin: *",
        "Access-Control-Allow-Methods: GET, POST, PUT, PATCH, DELETE, OPTIONS",
        "Access-Control-Allow-Headers: Content-Type, Authorization, X-Requested-With",
        "Access-Control-Allow-Private-Network: true",
        "Cache-Control: no-store",
        "Connection: close",
    ]
    writer.write(("\r\n".join(headers) + "\r\n\r\n").encode("utf-8") + body)
    await writer.drain()


async def handle_ws(reader, writer, path, key):
    accept = base64.b64encode(hashlib.sha1((key + WS_GUID).encode("utf-8")).digest()).decode("ascii")
    resp = (
        "HTTP/1.1 101 Switching Protocols\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        f"Sec-WebSocket-Accept: {accept}\r\n"
        "Access-Control-Allow-Origin: *\r\n\r\n"
    )
    writer.write(resp.encode("utf-8"))
    await writer.drain()

    prev_stats = None
    last_log_pos = 0
    if os.path.exists(ROUTER_LOG):
        last_log_pos = max(0, os.path.getsize(ROUTER_LOG) - 4096)

    async def drain_client():
        try:
            while not SHOULD_QUIT:
                hdr = await reader.readexactly(2)
                op = hdr[0] & 0x0F
                masked = (hdr[1] & 0x80) != 0
                plen = hdr[1] & 0x7F
                if plen == 126:
                    plen = int.from_bytes(await reader.readexactly(2), "big")
                elif plen == 127:
                    plen = int.from_bytes(await reader.readexactly(8), "big")
                if masked:
                    await reader.readexactly(4)
                payload = await reader.readexactly(plen) if plen > 0 else b""
                if op == 8:
                    return
                if op == 9:
                    pong = bytearray([0x8A, len(payload)]) + payload if len(payload) <= 125 else b"\x8a\x00"
                    writer.write(pong)
                    await writer.drain()
        except Exception:
            pass

    drain_task = asyncio.create_task(drain_client())
    try:
        while not SHOULD_QUIT and not drain_task.done():
            if path == "/traffic":
                stats = read_guarded_json(STATS_DB, {}) or {}
                now = time.time()
                up_t = int(stats.get("up_total") or 0)
                dn_t = int(stats.get("down_total") or 0)
                up_bps, dn_bps = 0, 0
                if prev_stats is not None:
                    dt = max(0.5, now - prev_stats[0])
                    up_bps = max(0, int((up_t - prev_stats[1]) / dt))
                    dn_bps = max(0, int((dn_t - prev_stats[2]) / dt))
                prev_stats = (now, up_t, dn_t)
                writer.write(make_ws_frame(json.dumps({"up": up_bps, "down": dn_bps})))
                await writer.drain()
            elif path == "/memory":
                inuse = 12 * 1024 * 1024
                stats = read_guarded_json(STATS_DB, {}) or {}
                pid = stats.get("pid")
                if pid and os.path.exists(f"/proc/{pid}/status"):
                    try:
                        with open(f"/proc/{pid}/status", "r") as pf:
                            m = re.search(r"VmRSS:\s+(\d+)\s+kB", pf.read())
                            if m:
                                inuse = int(m.group(1)) * 1024
                    except Exception:
                        pass
                writer.write(make_ws_frame(json.dumps({"inuse": inuse, "oslimit": 0})))
                await writer.drain()
            elif path == "/connections":
                writer.write(make_ws_frame(json.dumps(build_connections_payload())))
                await writer.drain()
            elif path == "/logs":
                if os.path.exists(ROUTER_LOG):
                    sz = os.path.getsize(ROUTER_LOG)
                    if sz < last_log_pos:
                        last_log_pos = 0
                    if sz > last_log_pos:
                        with open(ROUTER_LOG, "r", encoding="utf-8", errors="ignore") as f:
                            f.seek(last_log_pos)
                            chunk = f.read()
                            last_log_pos = f.tell()
                        for ln in chunk.splitlines():
                            ln = ln.strip()
                            if ln and not ln.startswith("<?php"):
                                writer.write(make_ws_frame(json.dumps({"type": "info", "payload": ln})))
                        await writer.drain()
            await asyncio.sleep(1.0)
    except Exception:
        pass
    finally:
        drain_task.cancel()


async def handle_client(reader, writer):
    try:
        raw_head = bytearray()
        while b"\r\n\r\n" not in raw_head:
            chunk = await asyncio.wait_for(reader.read(4096), timeout=10)
            if not chunk:
                writer.close()
                return
            raw_head.extend(chunk)
            if len(raw_head) > 65536:
                writer.close()
                return

        sep = raw_head.find(b"\r\n\r\n")
        head_bytes = bytes(raw_head[:sep])
        extra_body = bytes(raw_head[sep + 4 :])
        lines = head_bytes.decode("utf-8", errors="replace").split("\r\n")
        if not lines or len(lines[0].split(" ")) < 2:
            writer.close()
            return

        method, raw_target = lines[0].split(" ")[:2]
        method = method.upper()
        headers = {}
        for hl in lines[1:]:
            if ":" in hl:
                k, v = hl.split(":", 1)
                headers[k.strip().lower()] = v.strip()

        clen = int(headers.get("content-length", "0") or "0")
        while len(extra_body) < clen:
            more = await asyncio.wait_for(reader.read(min(65536, clen - len(extra_body))), timeout=10)
            if not more:
                break
            extra_body += more
        body_str = extra_body[:clen].decode("utf-8", errors="replace") if clen > 0 else ""

        parsed = urlparse(raw_target)
        path = unquote(parsed.path or "/")
        qs = parse_qs(parsed.query)

        if method == "OPTIONS":
            await send_http(writer, 204, b"")
            writer.close()
            return

        router = read_guarded_json(ROUTER_DB, {}) or {}
        secret = (router.get("dashboard_secret") or "").strip()
        if secret:
            auth = headers.get("authorization", "")
            qtok = (qs.get("token") or [""])[0]
            if auth != f"Bearer {secret}" and qtok != secret:
                await send_http(writer, 401, {"message": "Unauthorized"})
                writer.close()
                return

        if headers.get("upgrade", "").lower() == "websocket" and "sec-websocket-key" in headers:
            await handle_ws(reader, writer, path, headers["sec-websocket-key"])
            writer.close()
            return

        if path == "/":
            await send_http(writer, 200, {"hello": "clash"})
        elif path == "/version":
            await send_http(writer, 200, {"meta": True, "premium": True, "version": "OpenClash-PC 0.47.110 (Xray)"})
        elif path == "/configs":
            if method == "GET":
                await send_http(writer, 200, {
                    "port": int(router.get("http_port") or 0),
                    "socks-port": int(router.get("socks_port") or 1070),
                    "redir-port": 0,
                    "tproxy-port": 0,
                    "mixed-port": int(router.get("http_port") or router.get("socks_port") or 1070),
                    "allow-lan": router.get("listen_host") == "0.0.0.0",
                    "bind-address": router.get("listen_host") or "127.0.0.1",
                    "mode": router.get("proxy_mode") or "rule",
                    "log-level": router.get("log_level") or "warning",
                    "ipv6": bool(router.get("ipv6_enable")),
                    "tun": {"enable": False},
                })
            elif method in ("PATCH", "PUT"):
                data = json.loads(body_str) if body_str else {}
                patch = {}
                if "mode" in data:
                    patch["proxy_mode"] = str(data["mode"]).lower()
                if "log-level" in data:
                    patch["log_level"] = str(data["log-level"]).lower()
                if patch:
                    b64 = base64.b64encode(json.dumps(patch).encode()).decode()
                    php_helper(f'$p=json_decode(base64_decode("{b64}"),true); saveRouterSettings($p); reloadRouterIfRunning();', detached=True)
                await send_http(writer, 204, b"")
            else:
                await send_http(writer, 400, {"error": "Unsupported"})
        elif path == "/proxies" or path == "/group":
            await send_http(writer, 200, build_proxies_payload())
        elif path.startswith("/proxies/") and path.endswith("/delay"):
            pname = unquote(path[len("/proxies/") : -len("/delay")])
            tunnels = read_guarded_json(TUNNELS_DB, []) or []
            tun = next((t for t in tunnels if t.get("name") == pname or t.get("id") == pname), None)
            if not tun:
                await send_http(writer, 200, {"delay": 1 if pname == "DIRECT" else 0})
            else:
                test_url = (qs.get("url") or ["http://www.gstatic.com/generate_204"])[0]
                b64u = base64.b64encode(test_url.encode()).decode()
                b64id = base64.b64encode(tun["id"].encode()).decode()
                res_json = await php_helper_async(f'$t=findTunnel(base64_decode("{b64id}")); $r=testTunnelCurl($t, base64_decode("{b64u}")); echo json_encode($r);')
                r = json.loads(res_json)
                if r.get("ok"):
                    await send_http(writer, 200, {"delay": int(r.get("latency_ms") or 1)})
                else:
                    await send_http(writer, 504, {"message": r.get("error") or "Timeout"})
        elif path.startswith("/group/") and path.endswith("/delay"):
            res_json = await php_helper_async("echo json_encode(pingAllTunnelsLatency());")
            pings = json.loads(res_json) if res_json else {}
            tunnels = read_guarded_json(TUNNELS_DB, []) or []
            delays = {}
            for t in tunnels:
                p = pings.get(t["id"])
                if isinstance(p, dict) and p.get("ok") and p.get("latency_ms"):
                    delays[t.get("name") or t["id"]] = int(p["latency_ms"])
            await send_http(writer, 200, delays)
        elif path.startswith("/proxies/") and method == "PUT":
            pname = unquote(path[len("/proxies/") :])
            data = json.loads(body_str) if body_str else {}
            sel = str(data.get("name") or "")
            if sel:
                tunnels = read_guarded_json(TUNNELS_DB, []) or []
                groups = router.get("groups") or []
                rules = router.get("rules") or []
                tid = "direct" if sel == "DIRECT" else ("block" if sel == "REJECT" else None)
                if tid is None:
                    for g in groups:
                        if g.get("name") == sel or g.get("id") == sel:
                            tid = g["id"]
                            break
                if tid is None:
                    for t in tunnels:
                        if t.get("name") == sel or t.get("id") == sel:
                            tid = t["id"]
                            break
                if tid:
                    b64id = base64.b64encode(tid.encode()).decode()
                    if pname in ("GLOBAL", "🌐 Global"):
                        php_helper(f'saveRouterSettings(["global_target"=>base64_decode("{b64id}")]); reloadRouterIfRunning();', detached=True)
                    else:
                        matched_rule = next((r for r in rules if r.get("enabled") and ((r.get("name") or r.get("id")) == pname)), None)
                        if matched_rule:
                            b64rid = base64.b64encode(matched_rule["id"].encode()).decode()
                            php_helper(f'setRouterRuleTarget(base64_decode("{b64rid}"), base64_decode("{b64id}")); reloadRouterIfRunning();', detached=True)
                        else:
                            matched_grp = next((g for g in groups if (g.get("name") or g.get("id")) == pname), None)
                            if matched_grp and tid in (matched_grp.get("members") or []):
                                new_mems = [tid] + [m for m in matched_grp["members"] if m != tid]
                                g_patch = dict(matched_grp)
                                g_patch["members"] = new_mems
                                b64g = base64.b64encode(json.dumps(g_patch).encode()).decode()
                                php_helper(f'saveRouterGroup(json_decode(base64_decode("{b64g}"), true)); reloadRouterIfRunning();', detached=True)
            await send_http(writer, 204, b"")
        elif path == "/rules":
            await send_http(writer, 200, build_rules_payload())
        elif path == "/connections":
            if method == "DELETE":
                await php_helper_async("closeRouterConnections();")
                await send_http(writer, 204, b"")
            else:
                await send_http(writer, 200, build_connections_payload())
        elif path.startswith("/connections/") and method == "DELETE":
            await send_http(writer, 204, b"")
        elif path == "/providers/proxies":
            await send_http(writer, 200, {"providers": {}})
        elif path == "/providers/rules":
            await send_http(writer, 200, {"providers": {}})
        elif path == "/cache/fakeip/flush" and method == "POST":
            php_helper("reloadRouterIfRunning();", detached=True)
            await send_http(writer, 204, b"")
        elif path == "/restart" and method == "POST":
            await send_http(writer, 200, {"status": "ok"})
            php_helper("reloadRouterIfRunning();", detached=True)
        else:
            await send_http(writer, 404, {"message": "Not found"})
        writer.close()
    except Exception:
        try:
            writer.close()
        except Exception:
            pass


async def watch_script_reload(server):
    while not SHOULD_QUIT:
        await asyncio.sleep(2.0)
        try:
            pid_ok = False
            if os.path.exists(BRIDGE_PID):
                with open(BRIDGE_PID, "r") as pf:
                    pid_ok = (pf.read().strip() == str(os.getpid()))
            if not pid_ok:
                server.close()
                os._exit(0)
            if os.path.getmtime(__file__) != SCRIPT_MTIME:
                server.close()
                await asyncio.sleep(0.15)
                os.execv(sys.executable, [sys.executable, __file__])
        except Exception:
            pass


async def main():
    router = read_guarded_json(ROUTER_DB, {}) or {}
    host = router.get("listen_host") or "127.0.0.1"
    port = int(router.get("cn_port") or 9090)
    try:
        if os.path.exists(BRIDGE_PID):
            os.remove(BRIDGE_PID)
    except Exception:
        pass
    try:
        with open(BRIDGE_PID, "w") as f:
            f.write(str(os.getpid()))
    except Exception:
        pass

    server = await asyncio.start_server(handle_client, host, port, reuse_address=True)
    asyncio.create_task(watch_script_reload(server))
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    def _stop(*_):
        global SHOULD_QUIT
        SHOULD_QUIT = True
        sys.exit(0)
    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    asyncio.run(main())
