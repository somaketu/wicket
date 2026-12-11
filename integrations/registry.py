"""Central registry mapping adapter names to concrete sandboxed adapters."""

from __future__ import annotations

from integrations.base import AdapterError, BaseAdapter
from integrations.nmap import NmapAdapter
from integrations.recon import (
    DnsxAdapter,
    HttpxAdapter,
    NucleiAdapter,
    SubfinderAdapter,
    UroAdapter,
)

_REGISTRY: dict[str, BaseAdapter] = {
    "nmap": NmapAdapter(),
    "subfinder": SubfinderAdapter(),
    "dnsx": DnsxAdapter(),
    "httpx": HttpxAdapter(),
    "nuclei": NucleiAdapter(),
    "uro": UroAdapter(),
}


def get_adapter(name: str) -> BaseAdapter:
    adapter = _REGISTRY.get(name)
    if adapter is None:
        raise AdapterError(f"no registered adapter named {name!r}")
    return adapter


def list_adapters() -> list[str]:
    return sorted(_REGISTRY.keys())
