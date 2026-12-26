"""M05: devices send their logs straight to Blue over syslog (UDP and TCP on one port).

Syslog has no login, so only registered addresses are heard, and the registration says which parser to use:
BLUE_SYSLOG_DEVICES=10.10.0.1=fortigate,10.10.0.2=cisco. Lines are only unwrapped here; the parsers in normalize.py do the rest.
Device clocks must be set to UTC: FortiGate says its time zone, Cisco often does not.
"""
import os
import re
import socket
import threading
import time
from collections import Counter
from ipaddress import IPv4Address
from queue import Empty, Full, Queue
from socketserver import BaseRequestHandler, StreamRequestHandler, ThreadingTCPServer, UDPServer

from .normalize import PARSERS

LONGEST, BATCH, WAITING, CONNECTIONS = 16384, 2000, 20000, 64


def longest(source):
    """Bytes in one log. PowerShell logs whole pieces of code."""
    return 4 * LONGEST if source == "windows" else LONGEST


PRI = re.compile(r"^<\d{1,3}>")
EVENT = re.compile(rb"<Event[\s>]")       # the start of a Windows event, not of <EventID> or <EventData>
RFC5424 = re.compile(r"^1 (\S+) (\S+) (\S+) (\S+) \S+ (?:-|\[.*?\]) ?(.*)$", re.S)
CLOCK = r"[*.]?(?P<at>\w{3} +\d+ \d{4} [\d:]{8})(?:\.\d+)?(?: (?P<zone>[A-Z]\w*))?"
IOS = re.compile(rf"^(?:\d+: )?(?:(?P<host>[\w.-]+): )?(?:\d+: )?{CLOCK}: (?P<rest>%.*)$", re.S)
ASA = re.compile(rf"^{CLOCK}(?: (?P<host>[\w.-]+))? ?: (?P<rest>%.*)$", re.S)
ASA_ISO = re.compile(r"^(?P<iso>\d{4}-\d\d-\d\dT[\d:]{8})Z(?: (?P<host>[\w.-]+))? ?: (?P<rest>%.*)$", re.S)


def unwrap(source, line, sender):
    """Remove what syslog put around the vendor's own log line. A line of an unknown form is returned as it is, and its parser rejects it."""
    line = PRI.sub("", line.strip("\r\n\0 "), count=1)
    if source == "fortigate":
        return line[max(line.find("date="), 0):]
    if source == "suricata":
        return line[max(line.find("{"), 0):]
    if source == "windows":
        return line[max(min((i for i in (line.find("<Event"), line.find("{")) if i >= 0), default=0), 0):]
    if source == "cisco":
        m = ASA_ISO.match(line)
        if m:
            when = time.strftime("%b %d %Y %H:%M:%S", time.strptime(m["iso"], "%Y-%m-%dT%H:%M:%S"))
        else:
            m = ASA.match(line) or IOS.match(line)
            if not m or m["zone"] not in (None, "UTC", "GMT"):
                return line
            when = m["at"]
        return f"{when} UTC: {m['host'] or sender} {m['rest']}"
    if "msg=audit(" in line:
        start = re.search(r"(node=\S+ )?type=\w+ msg=audit\(", line)
        return line[start.start():].replace("#035", "\x1d") if start else line      # rsyslog may write the 0x1D byte as #035
    if m := RFC5424.match(line):
        return f"{m[1]} {m[2]} {m[3]}{'' if m[4] == '-' else f'[{m[4]}]'}: {m[5]}"
    return line


def registered():
    """{address: source} from the settings. A mistake stops the start, so that a device is never silently ignored."""
    out = {}
    for pair in filter(None, (p.strip() for p in os.getenv("BLUE_SYSLOG_DEVICES", "").split(","))):
        address, _, source = pair.partition("=")
        if source not in PARSERS:
            raise RuntimeError(f"BLUE_SYSLOG_DEVICES: {pair!r} must be address=source, with source one of {', '.join(PARSERS)}")
        out[str(IPv4Address(address))] = source
    return out


class Receiver:
    """Collects lines and hands them to `ingest` in batches, never faster than `ingest` can work."""

    def __init__(self, devices, ingest, host="127.0.0.1", port=5514):
        self.devices, self.ingest = devices, ingest
        self.waiting, self.stopping = Queue(WAITING), threading.Event()
        self.counts, self.seen, self.guard = {a: Counter() for a in devices}, {}, threading.Lock()
        self.unknown = self.errors = 0
        self.slots = threading.BoundedSemaphore(CONNECTIONS)
        receiver = self

        class Udp(BaseRequestHandler):
            def handle(self):
                receiver.take(self.client_address[0], self.request[0])

        class Tcp(StreamRequestHandler):
            def handle(self):
                for line in frames(self.rfile, receiver.devices.get(self.client_address[0])):
                    if receiver.stopping.is_set() or not receiver.take(self.client_address[0], line, wait=True):
                        return

        class TcpServer(ThreadingTCPServer):
            daemon_threads, allow_reuse_address, block_on_close = True, True, False

            def verify_request(self, request, client):
                if client[0] not in receiver.devices:
                    receiver.count_unknown()
                    return False
                return receiver.slots.acquire(blocking=False)

            def process_request_thread(self, request, client):
                try:
                    super().process_request_thread(request, client)
                finally:
                    receiver.slots.release()

            def handle_error(self, request, client):       # a device that hangs up is normal
                pass

        self.tcp = TcpServer((host, port), Tcp)
        self.port = self.tcp.server_address[1]
        try:
            self.udp = UDPServer((host, self.port), Udp)
        except OSError:
            self.tcp.server_close()
            raise
        self.udp.max_packet_size = 65535
        self.udp.socket.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)      # room for a burst
        self.threads = [threading.Thread(target=f, daemon=True) for f in (self.tcp.serve_forever, self.udp.serve_forever, self.work)]
        for t in self.threads:
            t.start()

    def count_unknown(self):
        with self.guard:
            self.unknown += 1

    def take(self, address, data, wait=False):
        """Queue one line. UDP drops it when the queue is full; TCP waits, which makes the device wait too."""
        source = self.devices.get(address)
        if source is None:
            self.count_unknown()
            return False
        self.seen[address] = time.time()
        if len(data) > longest(source):
            return self.count(address, "too_long")
        item = address, source, unwrap(source, data.decode("utf-8", "replace"), address)
        while not self.stopping.is_set():
            try:
                self.waiting.put(item, timeout=1 if wait else 0.001)
                return self.count(address, "received")
            except Full:
                if not wait:
                    return self.count(address, "dropped")
        return False

    def count(self, address, what, n=1):
        with self.guard:
            self.counts[address][what] += n
        return True

    def work(self):
        while not (self.stopping.is_set() and self.waiting.empty()):
            batch = []
            try:
                batch.append(self.waiting.get(timeout=.5))
                time.sleep(0 if self.stopping.is_set() else .5)       # let the rest of a burst arrive
                while len(batch) < BATCH:
                    batch.append(self.waiting.get_nowait())
            except Empty:
                pass
            if not batch:
                continue
            began = time.monotonic()
            try:
                unused = {r["index"] for r in self.ingest([(source, line) for _, source, line in batch])["rejected"]}
            except Exception:      # keep listening: one bad batch must not make Blue deaf
                self.errors += 1
                for address, *_ in batch:
                    self.count(address, "failed")
                continue
            for i, (address, *_) in enumerate(batch):
                self.count(address, "not_used" if i in unused else "used")
            self.stopping.wait(time.monotonic() - began)       # leave the analyst at least half of the time

    def status(self):
        with self.guard:
            return {"port": self.port, "waiting": self.waiting.qsize(), "unknown_senders": self.unknown, "failed_batches": self.errors,
                    "devices": [{"address": a, "source": s, "last_seen": self.seen.get(a),
                                 **{k: self.counts[a][k] for k in ("received", "used", "not_used", "dropped", "too_long", "failed")}} for a, s in self.devices.items()]}

    def stop(self):
        """Stop listening, then analyse what is already here."""
        for server in (self.tcp, self.udp):
            server.shutdown()
            server.server_close()
        self.stopping.set()
        self.threads[-1].join(30)


def frames(stream, source=None):
    """Split a TCP stream into messages (RFC 6587): `<length> <message>` as FortiGate sends, or one message per line as rsyslog does.
    A Windows event may cover many lines, because a new scheduled task or service carries text with line breaks. It ends at </Event>."""
    limit = max(4 * LONGEST, 2 * longest(source))      # above the longest log, so that one that is too long is counted and the next is still read
    while first := stream.read(1):
        if first.isdigit() and first != b"0":
            digits = first
            while (c := stream.read(1)).isdigit() and len(digits) < 6:
                digits += c
            if c != b" ":
                return           # not a length: the stream cannot be followed any more
            size = int(digits)
            if size > limit:
                return
            data = stream.read(size)
            if len(data) < size:
                return
            yield data
        elif first not in b"\r\n\0":
            line = first + stream.readline(limit)
            unfinished = source == "windows" and EVENT.search(line) and b"</Event>" not in line
            while unfinished and line.endswith(b"\n"):
                more = stream.readline(limit)
                if EVENT.search(more):       # the event before it never ended; do not lose this one too
                    yield line
                    line = more
                else:
                    line += more
                if not more or len(line) > limit:
                    return
                unfinished = b"</Event>" not in more
            if not line.endswith(b"\n"):
                return           # cut off or endless
            yield line


def start(ingest):
    """The receiver from the settings, or None when no device is registered."""
    devices = registered()
    if not devices:
        return None
    host, _, port = (os.getenv("BLUE_SYSLOG_LISTEN") or "127.0.0.1:5514").rpartition(":")
    return Receiver(devices, ingest, host, int(port))
