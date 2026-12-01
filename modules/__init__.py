"""Panoptes feature modules.

engine   - the local, keyless detection engine behind POST /api/v2/check
honeypot - decoy login page, local IOC store and STIX 2.1 export
shared   - cross-module event bus
"""
from importlib import import_module

_ROUTER_MODULE_MAP = {"honeypot_router": "honeypot"}


def __getattr__(name):
    module_name = _ROUTER_MODULE_MAP.get(name)
    if not module_name:
        raise AttributeError(f"module 'modules' has no attribute '{name}'")
    router = import_module(f".{module_name}", __name__).router
    globals()[name] = router
    return router


__all__ = ["honeypot_router"]
