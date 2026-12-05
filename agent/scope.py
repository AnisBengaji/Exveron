"""Scope guard for the agent — enforced at the tool layer, fails closed.
A target that cannot be proven in-scope is refused. Cannot be prompted past."""
from __future__ import annotations

import ipaddress
import socket
from urllib.parse import urlparse


class ScopeViolation(Exception):
    pass


class Scope:
    def __init__(self, cidrs, hosts, ports=None, budgets=None):
        self.cidrs = [ipaddress.ip_network(c, strict=False) for c in cidrs]
        self.hosts = {h.lower() for h in hosts}
        self.ports = set(ports or [])
        self.budgets = budgets or {}

    def check(self, target: str, port: int | None = None) -> str:
        host = self._host(target)
        if not host:
            raise ScopeViolation(f"no host in {target!r}")
        is_ip = self._is_ip(host)
        if not is_ip and host.lower() not in self.hosts:
            raise ScopeViolation(f"host not in allowlist: {host!r}")
        try:
            ips = {host} if is_ip else {ai[4][0] for ai in socket.getaddrinfo(host, None)}
        except socket.gaierror as e:
            raise ScopeViolation(f"cannot resolve {host!r}: {e}") from e
        for ip in ips:
            if not any(ipaddress.ip_address(ip) in n for n in self.cidrs):
                raise ScopeViolation(f"{host} -> {ip} outside allowed range")
        if port is not None and self.ports and port not in self.ports:
            raise ScopeViolation(f"port {port} not allowed")
        return sorted(ips)[0]

    @staticmethod
    def _host(t: str):
        t = t.strip()
        return urlparse(t).hostname if "://" in t else (t.split("/")[0].split(":")[0] or None)

    @staticmethod
    def _is_ip(h: str) -> bool:
        try:
            ipaddress.ip_address(h)
            return True
        except ValueError:
            return False