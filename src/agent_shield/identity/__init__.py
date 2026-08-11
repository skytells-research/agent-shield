"""Workload-identity provider abstraction (the concrete integration point
for future OAuth / SPIFFE-SPIRE / cloud service-principal integrations).
"""

from agent_shield.identity.providers import (
    IdentityProvider,
    JwtIdentityProvider,
    StaticIdentityProvider,
)

__all__ = ["IdentityProvider", "StaticIdentityProvider", "JwtIdentityProvider"]
