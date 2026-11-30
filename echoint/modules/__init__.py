"""Module registry. Importing this package registers every built-in module."""

from echoint.modules.base import REGISTRY, Context, Module, ScanOptions, register

# Import order defines nothing functional; each import registers its modules.
from echoint.modules import (  # noqa: F401,E402
    archives,
    avatars,
    breaches,
    colleagues,
    corroborate,
    discovery,
    dnsintel,
    email,
    employees,
    enrich,
    geo,
    harvest,
    ip,
    maigret,
    orgprofile,
    person,
    registers,
    registers_intl,
    subdomains,
    username,
)

__all__ = ["REGISTRY", "Context", "Module", "ScanOptions", "register"]
