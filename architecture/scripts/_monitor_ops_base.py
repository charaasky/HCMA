# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""Shared leaf types and constants for MonitorFacade and its governance/incident mixins."""


def _slug_skill(s):
    """Canonical skill ID slug. Must match router_skills._slug: both delegate to the standard-library
    leaf module slug_canon.slug. The monitor imports slug_canon, not the agent's dashboard router."""
    import slug_canon
    return slug_canon.slug(s)


class OpError(ValueError):
    """Invalid, malformed, or untyped operation (denied)."""



# Tipos de acción gobernada que SÍ son el camino de salida de safe-mode (incidentes). Los demás
# (aprobar herramienta, detener servicio) mutan estado/detección y se RE-VALIDAN contra safe-mode al
# ejecutarse (no deben correr en FROZEN/DEGRADED).
_INCIDENT_ACTION_TYPES = frozenset({
    "rehabilitar_incidente", "eliminar_incidente", "parchear_rehabilitar_incidente",
    "rehabilitate_incident", "delete_incident", "patch_rehabilitate_incident",
})

