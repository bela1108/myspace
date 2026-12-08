'''Public lazy exports for tenant-scoped latency gating.'''

__all__ = [
    'DecisionStatus',
    'ImportReport',
    'ReplayConfig',
    'ReplayResult',
    'SLOReference',
    'TenantDecision',
    'TenantGate',
    'TenantObservation',
    'generate_replay_records',
    'low_frequency_memory_probe',
    'run_replay',
]


def __getattr__(name):
    if name in __all__:
        from hdrh import tenant_gating

        return getattr(tenant_gating, name)
    raise AttributeError(f'module {__name__!r} has no attribute {name!r}')
