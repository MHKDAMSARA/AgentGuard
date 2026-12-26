"""Open connections with their process, DNS servers, and the addresses of allowed websites."""
from __future__ import annotations

import ipaddress
import os
import socket
import struct
import subprocess
import threading
import time

from . import tools

# Connections that are being opened, are open, or were open a moment ago. Not: listening
# sockets, connections being accepted, and TIME_WAIT (which has no process any more).
_STATES = {3: "SYN_SENT", 5: "ESTABLISHED", 6: "FIN_WAIT1", 7: "FIN_WAIT2",
           8: "CLOSE_WAIT", 9: "CLOSING", 10: "LAST_ACK"}


def address(text):
    """An ip address object, with ::ffff:1.2.3.4 as plain 1.2.3.4. None when it is not one."""
    try:
        ip = ipaddress.ip_address(str(text).strip("[]").split("%", 1)[0])
    except ValueError:
        return None
    return getattr(ip, "ipv4_mapped", None) or ip


def is_destination(ip) -> bool:
    """False for "no address": 0.0.0.0 to 0.255.255.255 and ::"""
    return ip is not None and not ip.is_unspecified and not (ip.version == 4 and int(ip) < 1 << 24)


def _tcp_table(family: int) -> bytes:
    import ctypes
    api = ctypes.WinDLL("iphlpapi").GetExtendedTcpTable
    size = ctypes.c_ulong(0)
    for _ in range(5):  # the table can grow between the two calls
        buf = ctypes.create_string_buffer(size.value or 4)
        size.value = len(buf)
        rc = api(buf, ctypes.byref(size), False, family, 5, 0)  # 5: all rows, with the owner
        if rc == 0:
            return buf.raw
        if rc != 122:  # ERROR_INSUFFICIENT_BUFFER
            break
        size.value += 4096
    raise OSError("GetExtendedTcpTable failed (%s)" % rc)


def parse_tcp4(raw: bytes) -> list[tuple]:
    out = []
    for i in range(struct.unpack_from("<I", raw)[0]):
        state, _la, _lp, addr, port, pid = struct.unpack_from("<II4s4s4sI", raw, 4 + 24 * i)
        out.append((pid, addr, port, state))
    return _rows(out)


def parse_tcp6(raw: bytes) -> list[tuple]:
    out = []
    for i in range(struct.unpack_from("<I", raw)[0]):
        _la, _ls, _lp, addr, _scope, port, state, pid = struct.unpack_from("<16sI4s16sI4sII", raw, 4 + 56 * i)
        out.append((pid, addr, port, state))
    return _rows(out)


def _rows(found) -> list[tuple]:
    rows = []
    for pid, addr, port, state in found:
        ip = address(ipaddress.ip_address(addr))
        if state in _STATES and is_destination(ip):
            rows.append((pid, ip, int.from_bytes(port[:2], "big"), _STATES[state]))
    return rows


def tcp_connections() -> list[tuple]:
    """[(pid, address, port, state)] for IPv4 and IPv6. Numeric states: works in every language."""
    if os.name != "nt":
        return []
    rows, failed = [], None
    for family, parse in ((2, parse_tcp4), (23, parse_tcp6)):
        try:
            rows += parse(_tcp_table(family))
        except OSError as exc:  # e.g. IPv6 is switched off: the other one still counts
            failed = exc
    if failed and not rows:
        raise failed
    return rows


def parse_udp(text: str) -> list[tuple]:
    """UDP rows of `netstat -ano` that name a remote address: [(pid, address, port)]"""
    rows = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 4 or parts[0].upper() != "UDP" or not parts[-1].isdigit():
            continue
        host, _, port = parts[2].rpartition(":")
        ip = address(host)
        if is_destination(ip) and port.isdigit() and int(port):
            rows.append((int(parts[-1]), ip, int(port)))
    return rows


def udp_connections() -> list[tuple]:
    """Only netstat knows the remote side of a UDP socket. Its UDP rows have no translated words."""
    if os.name != "nt":
        return []
    out = subprocess.run([tools.system("netstat"), "-ano"], capture_output=True, text=True,
                         errors="replace", timeout=8,
                         creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0)).stdout
    return parse_udp(out)


def dns_servers() -> set:
    """The DNS servers this PC is set up to use."""
    found: set = set()
    if os.name != "nt":
        return found
    import winreg
    for service in ("Tcpip", "Tcpip6"):
        base = r"SYSTEM\CurrentControlSet\Services\%s\Parameters" % service
        paths = [base]
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, base + r"\Interfaces") as key:
                paths += [base + "\\Interfaces\\" + winreg.EnumKey(key, i)
                          for i in range(winreg.QueryInfoKey(key)[0])]
        except OSError:
            pass
        for path in paths:
            try:
                key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path)
            except OSError:
                continue
            with key:
                for name in ("NameServer", "DhcpNameServer", "Dhcpv6DNSServers"):
                    try:
                        value = winreg.QueryValueEx(key, name)[0]
                    except OSError:
                        continue
                    if isinstance(value, bytes):
                        found |= {address(ipaddress.ip_address(value[i:i + 16]))
                                  for i in range(0, len(value) - 15, 16)}
                    else:
                        found |= {address(x) for x in str(value).replace(",", " ").split()}
    found.discard(None)
    return found


def _lookup(host: str) -> set:
    try:
        return {address(x[4][0]) for x in socket.getaddrinfo(host, None)} - {None}
    except (OSError, UnicodeError):
        return set()


class AllowedAddresses:
    """Does an address belong to one of the allowed websites?

    Asked only when a program contacts an address that is not known yet. The program has just
    looked the name up itself, so Windows gives the guard the same answer.
    """
    WAIT = 3.0     # seconds for all lookups together
    AGAIN = 5.0    # do not ask more often than this
    KEEP = 3600.0

    def __init__(self, lookup=_lookup):
        self._lookup = lookup
        self._known: dict = {}  # address -> (host, time)
        self._asked = -self.AGAIN
        self._asked_for: tuple = ()
        self._lock = threading.Lock()

    def _find(self, ip, hosts) -> bool:
        with self._lock:
            host, when = self._known.get(ip, ("", 0.0))
        return host in hosts and time.monotonic() - when < self.KEEP

    def _ask(self, host) -> None:
        for ip in self._lookup(host):
            with self._lock:
                self._known[ip] = (host, time.monotonic())

    def contains(self, ip, allow_hosts) -> bool:
        # "*.example.com" stands for names nobody can list, so it cannot be looked up
        hosts = tuple(str(h) for h in allow_hosts if h and not str(h).startswith("*"))
        if self._find(ip, hosts):
            return True
        now = time.monotonic()
        if hosts == self._asked_for and now - self._asked < self.AGAIN:
            return False
        self._asked, self._asked_for = now, hosts
        threads = [threading.Thread(target=self._ask, args=(h,), daemon=True) for h in hosts]
        for t in threads:
            t.start()
        for t in threads:
            t.join(max(0.0, now + self.WAIT - time.monotonic()))
        return self._find(ip, hosts)
