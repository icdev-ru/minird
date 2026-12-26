#!/bin/bash
# MiniRD server for Ubuntu 24.
#   sudo bash install-server.sh            install or update (port 40000)
#   sudo bash install-server.sh 45000      use another port
#   sudo bash install-server.sh remove     uninstall
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "Запустите через sudo: sudo bash $0"; exit 1; }
DIR=/opt/minird
UNIT=/etc/systemd/system/minird.service
OLD=filesxchange  # the name of this server up to version 2.0
OLD_UNIT=/etc/systemd/system/$OLD.service
remove_old() {
  systemctl disable --now $OLD 2>/dev/null || true
  rm -f "$OLD_UNIT" "/opt/$OLD/fxc_server.py"; rmdir "/opt/$OLD" 2>/dev/null || true
}
if [ "${1:-}" = remove ]; then
  systemctl disable --now minird 2>/dev/null || true
  remove_old
  rm -f "$UNIT" "$DIR/minird_server.py"; rmdir "$DIR" 2>/dev/null || true
  systemctl daemon-reload
  echo "Сервер MiniRD удалён."; exit 0
fi
# without a port on the command line keep the one of the installed server
old_port() { cat "$UNIT" "$OLD_UNIT" 2>/dev/null | sed -n 's/^ExecStart=.*--port \([0-9]*\).*/\1/p' | head -1; }
PORT=${1:-$(old_port || true)}; PORT=${PORT:-40000}
[[ $PORT =~ ^[0-9]+$ ]] && [ "$PORT" -ge 1024 ] && [ "$PORT" -le 65534 ] || { echo "Порт должен быть числом от 1024 до 65534"; exit 1; }
if ! python3 -c 'import cryptography' 2>/dev/null; then
  apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq python3 python3-cryptography
fi
mkdir -p "$DIR"
cat > "$DIR/minird_server.py" <<'MINIRD_END'
#!/usr/bin/env python3
"""MiniRD rendezvous server.

Introduces two computers to each other. Never carries file data: it relays only
small end-to-end encrypted connection messages (TCP) and tells clients their
public address (UDP, on PORT and PORT+1).
"""
import argparse
import asyncio
import hashlib
import ipaddress
import json
import logging
import os
import random
import signal
import socket
import time

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

VERSION = 1
SERVER_VERSION = 2  # 2: permanent numbers
MAX_LINE = 64 * 1024
MAX_PER_IP = 200
log = logging.getLogger("minird")


def device_number(dev):
    """Permanent 9-digit number of a computer, derived from its key."""
    return str(100_000_000 + int(dev[:15], 16) % 900_000_000)


class Bucket:
    """Token bucket: `rate` per second, up to `burst`."""

    def __init__(self, rate, burst):
        self.rate, self.burst, self.tokens, self.t = rate, burst, burst, time.monotonic()

    def take(self, n=1):
        t = time.monotonic()
        self.tokens = min(self.burst, self.tokens + (t - self.t) * self.rate)
        self.t = t
        if self.tokens < n:
            return False
        self.tokens -= n
        return True


class Client:
    def __init__(self, writer, ip):
        self.writer, self.ip = writer, ip
        self.dev = self.slot = None
        self.watch = set()
        self.msgs = Bucket(20, 200)
        self.code_tries = Bucket(0.2, 10)

    def send(self, **msg):
        if self.writer.transport.get_write_buffer_size() > 1 << 20:
            self.writer.transport.abort()
            return
        self.writer.write(json.dumps(msg, separators=(",", ":")).encode() + b"\n")


class Server:
    def __init__(self, port):
        self.port = port
        self.by_dev, self.by_slot, self.by_num, self.watchers = {}, {}, {}, {}
        self.per_ip = {}
        self.ip_codes = {}

    # ---- helpers
    def new_slot(self):
        digits = 4
        while len(self.by_slot) > 0.2 * 9 * 10 ** (digits - 1):
            digits += 1
        while True:
            s = str(random.SystemRandom().randrange(10 ** (digits - 1), 10 ** digits))
            if s not in self.by_slot:
                return s

    def presence(self, dev, online):
        num = device_number(dev)
        for key in (dev, "n:" + num):
            for c in self.watchers.get(key, ()):
                c.send(t="presence", dev=dev, num=num, online=online)

    def set_watch(self, c, devs):
        for d in c.watch:
            s = self.watchers.get(d)
            if s:
                s.discard(c)
                if not s:
                    del self.watchers[d]
        c.watch = set(devs)
        for d in c.watch:
            self.watchers.setdefault(d, set()).add(c)

    # ---- one client connection
    async def handle(self, reader, writer):
        ip = writer.get_extra_info("peername")[0]
        ip = ip[7:] if ip.startswith("::ffff:") else ip
        if self.per_ip.get(ip, 0) >= MAX_PER_IP:
            writer.close()
            return
        self.per_ip[ip] = self.per_ip.get(ip, 0) + 1
        sock = writer.get_extra_info("socket")
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        c = Client(writer, ip)
        try:
            await self.session(reader, c)
        except (OSError, asyncio.TimeoutError, asyncio.IncompleteReadError, ValueError, KeyError, TypeError,
                AttributeError, InvalidSignature) as e:
            log.debug("client %s: %r", c.dev, e)
        finally:
            self.per_ip[ip] -= 1
            if not self.per_ip[ip]:
                del self.per_ip[ip]
            self.set_watch(c, ())
            if c.slot and self.by_slot.get(c.slot) is c:
                del self.by_slot[c.slot]
            if c.dev and self.by_dev.get(c.dev) is c:
                del self.by_dev[c.dev]
                num = device_number(c.dev)
                if self.by_num.get(num) is c:
                    del self.by_num[num]
                self.presence(c.dev, False)
                log.info("offline %s (%d online)", c.dev, len(self.by_dev))
            writer.close()

    async def session(self, reader, c):
        async def recv(timeout):
            line = await asyncio.wait_for(reader.readline(), timeout)
            if not line.endswith(b"\n"):
                raise asyncio.IncompleteReadError(line, None)
            return json.loads(line)

        hello = await recv(10)
        if hello["t"] != "hello" or hello["v"] != VERSION:
            c.send(t="error", code="version")
            return
        pub = bytes.fromhex(hello["pub"])
        nonce = os.urandom(32).hex()
        c.send(t="challenge", nonce=nonce)
        auth = await recv(10)
        Ed25519PublicKey.from_public_bytes(pub).verify(bytes.fromhex(auth["sig"]), b"fxc-login:" + nonce.encode())
        dev = hashlib.sha256(pub).hexdigest()[:32]
        old = self.by_dev.get(dev)
        if old:
            old.send(t="error", code="replaced")
            old.writer.close()
        c.dev = dev
        self.by_dev[dev] = c
        c.slot = self.new_slot()
        self.by_slot[c.slot] = c
        num = device_number(dev)
        self.by_num[num] = c
        c.send(t="welcome", slot=c.slot, ip=c.ip, ver=SERVER_VERSION, num=num)
        self.presence(dev, True)
        log.info("online %s from %s (%d online)", dev, c.ip, len(self.by_dev))
        while True:
            m = await recv(75)
            if not c.msgs.take():
                c.send(t="error", code="rate")
                continue
            kind = m["t"]
            if kind == "ping":
                c.send(t="pong")
            elif kind == "send":
                self.route(c, m)
            elif kind == "new_slot":
                self.by_slot.pop(c.slot, None)
                c.slot = self.new_slot()
                self.by_slot[c.slot] = c
                c.send(t="slot", slot=c.slot)
            elif kind == "watch":
                devs = [str(d) for d in m["devs"][:500]]
                nums = [str(n)[:9] for n in m.get("nums", ())[:500]]
                self.set_watch(c, devs + ["n:" + n for n in nums])
                for d in devs:
                    c.send(t="presence", dev=d, num=device_number(d) if _is_dev(d) else "", online=d in self.by_dev)
                for n in nums:
                    p = self.by_num.get(n)
                    c.send(t="presence", dev=p.dev if p else None, num=n, online=p is not None)
            await c.writer.drain()

    def route(self, c, m):
        conn = str(m["conn"])[:64]
        if "slot" in m or "num" in m:
            if len(self.ip_codes) > 10000:
                self.ip_codes.clear()
            by_ip = self.ip_codes.setdefault(c.ip, Bucket(0.5, 30))
            if not c.code_tries.take() or not by_ip.take():
                c.send(t="fail", conn=conn, code="rate")
                return
            peer = self.by_slot.get(str(m["slot"])) if "slot" in m else self.by_num.get(str(m["num"]))
        else:
            peer = self.by_dev.get(str(m["dev"]))
        if peer is None or peer is c:
            c.send(t="fail", conn=conn, code="self" if peer is c else "offline")
            return
        peer.send(t="msg", conn=conn, dev=c.dev, body=m["body"])


def _is_dev(d):
    return len(d) == 32 and all(c in "0123456789abcdef" for c in d)


class Reflector(asyncio.DatagramProtocol):
    """Tells a client which public address its UDP packets come from."""

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        if len(data) < 64 or data[:4] != b"FXS?":  # the reply is never longer than the request
            return
        ip = ipaddress.ip_address(addr[0].split("%")[0])
        if ip.version == 6 and ip.ipv4_mapped:
            ip = ip.ipv4_mapped
        reply = b"FXS!" + data[4:12] + addr[1].to_bytes(2, "big") + ip.packed
        self.transport.sendto(reply, addr)


async def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=40000)
    ap.add_argument("-v", action="store_true")
    a = ap.parse_args()
    logging.basicConfig(level=logging.DEBUG if a.v else logging.INFO, format="%(message)s")
    srv = Server(a.port)
    hosts = ["0.0.0.0"]
    try:
        socket.create_server(("::1", 0), family=socket.AF_INET6).close()
        hosts.append("::")
    except OSError:
        pass
    server = await asyncio.start_server(srv.handle, hosts, a.port, limit=MAX_LINE)
    loop = asyncio.get_running_loop()
    for h in hosts:
        for p in (a.port, a.port + 1):
            fam = socket.AF_INET6 if ":" in h else socket.AF_INET
            s = socket.socket(fam, socket.SOCK_DGRAM)
            if fam == socket.AF_INET6:
                s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            s.bind((h, p))
            s.setblocking(False)
            await loop.create_datagram_endpoint(Reflector, sock=s)
    log.info("MiniRD server: TCP+UDP %d, UDP %d", a.port, a.port + 1)
    stop = asyncio.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(sig, stop.set)
    await stop.wait()
    server.close()


if __name__ == "__main__":
    asyncio.run(main())
MINIRD_END
cat > "$UNIT" <<UNIT_END
[Unit]
Description=MiniRD rendezvous server
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=/usr/bin/python3 $DIR/minird_server.py --port $PORT
Restart=always
RestartSec=2
DynamicUser=yes
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
UNIT_END
systemctl daemon-reload
systemctl stop $OLD 2>/dev/null || true  # it holds the same ports
systemctl enable minird >/dev/null 2>&1
systemctl restart minird
if command -v ufw >/dev/null && ufw status | grep -q "Status: active"; then
  ufw allow "$PORT/tcp" >/dev/null; ufw allow "$PORT:$((PORT + 1))/udp" >/dev/null
  echo "Порты открыты в брандмауэре ufw."
fi
works=
for _ in $(seq 20); do
  sleep 0.5
  if (exec 3<>"/dev/tcp/127.0.0.1/$PORT") 2>/dev/null; then works=1; break; fi
done
if [ -z "$works" ]; then
  echo "Сервис не запустился. Журнал:"; journalctl -u minird -n 20 --no-pager
  if [ -f "$OLD_UNIT" ]; then
    systemctl disable --now minird 2>/dev/null || true
    systemctl start $OLD && echo "Возвращён прежний сервер FilesXChange."
  fi
  exit 1
fi
if [ -f "$OLD_UNIT" ]; then
  remove_old; systemctl daemon-reload
  echo "Прежний сервер FilesXChange заменён."
fi
IP=$(ip -4 route get 1.1.1.1 2>/dev/null | sed -n 's/.* src \([0-9.]*\).*/\1/p')
echo
echo "Сервер MiniRD работает и будет запускаться сам после перезагрузки."
echo "Нужны открытые порты: TCP $PORT, UDP $PORT и UDP $((PORT + 1))."
echo "Если у хостинга есть свой брандмауэр (Security Group), откройте их и там."
echo "Адрес для программы: ${IP:-ВАШ_IP}:$PORT"
