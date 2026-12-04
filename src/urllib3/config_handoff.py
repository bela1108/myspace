"""Optional configuration-change handoff for connection pools.

A long-running service may rotate its CA (or other security) configuration
while a response stream on an older connection has not been fully consumed.
This module provides an opt-in handoff mechanism that keeps the two
configuration generations isolated:

* every connection created while a generation is active records that
  generation config_version;
* newly created connections are built with the newest generation security
  and connection keywords (for example ca_certs);
* a streaming response keeps owning its original connection, so the old
  stream finishes under the configuration it started with;
* when an old-generation connection is returned to the pool it is closed
  instead of being reused, and the next request selects or creates a
  current-generation connection.

The feature is disabled unless a ConfigHandoff (or an equivalent
configuration description) is supplied to the pool. Enabling it with
missing configuration items raises ConfigHandoffError (a ValueError)
before any connection is created.

The implementation is intentionally small and dependency-free so test
fixtures can replace the network with fake connections that only record
their config_version.
"""

from __future__ import annotations

import threading
import types
import typing
from dataclasses import dataclass, field, fields

from .exceptions import ConfigHandoffError

if typing.TYPE_CHECKING:
    from .connectionpool import HTTPConnectionPool

__all__ = (
    "ConfigHandoffError",
    "ConnectionConfig",
    "ConfigHandoff",
    "ConfigVersion",
    "SecurityConfig",
    "CAConfig",
    "PoolConfig",
    "HandoffConfig",
    "ConfigurationHandoff",
    "ConfigHandoffManager",
    "coerce_connection_config",
    "coerce_config_handoff",
    "connection_config_version",
    "tag_connection_config_version",
    "handoff_pool_config",
)

# Connection constructor keywords that describe the security/TLS
# configuration generation and must follow a handoff onto new connections.
SECURITY_CONFIG_KEYS: typing.Final[tuple[str, ...]] = (
    "ca_certs",
    "ca_cert_dir",
    "ca_cert_data",
    "ssl_context",
    "cert_file",
    "key_file",
    "cert_reqs",
    "key_password",
    "ssl_version",
    "ssl_minimum_version",
    "ssl_maximum_version",
    "assert_hostname",
    "assert_fingerprint",
    "server_hostname",
)

_VERSION_KEYS = ("config_version", "version")

# Sentinel used to distinguish a connection with no recorded version from
# an explicit None version.
_UNVERSIONED: typing.Final[object] = object()


def _is_missing_version(value: typing.Any) -> bool:
    return value is None or (isinstance(value, str) and not value.strip())


def connection_config_version(conn: typing.Any) -> typing.Any:
    """Return the configuration version recorded on conn.

    Checks the config_version attribute (the marker used by the fake
    connections in handoff fixtures) and the private _config_version
    fallback. Returns _UNVERSIONED when the connection carries no marker.
    """
    for attr in ("config_version", "_config_version"):
        if hasattr(conn, attr):
            return getattr(conn, attr)
    return _UNVERSIONED


def tag_connection_config_version(conn: typing.Any, version: typing.Any) -> None:
    """Stamp version onto a freshly created connection.

    Real urllib3 connections are ordinary objects with a __dict__ and test
    fakes follow the same convention. The assignment is best-effort for
    exotic slot-based fakes: reconciliation then falls back to treating the
    connection as belonging to an unknown (older) generation.
    """
    try:
        conn.config_version = version
    except (AttributeError, TypeError):
        try:
            conn._config_version = version
        except (AttributeError, TypeError):
            pass


@dataclass(frozen=True)
class ConnectionConfig:
    """Immutable snapshot of one configuration generation.

    config_version is the non-empty identifier of this generation;
    connections created while this snapshot is active record it as their
    config_version. It may be an int (1), a string ("ca-v2"), or any other
    comparable value.

    The ca_* / ssl_context fields carry CA trust material for the generation.
    Any subset may be provided; version-only snapshots are accepted for
    non-TLS pools and for fake connection fixtures that only observe the
    version marker. connection_kwargs carries additional keywords forwarded
    to the connection class for new connections of this generation.
    """

    config_version: typing.Any
    ca_certs: str | None = None
    ca_cert_dir: str | None = None
    ca_cert_data: str | bytes | None = None
    ssl_context: typing.Any = None
    cert_file: str | None = None
    key_file: str | None = None
    cert_reqs: int | str | None = None
    key_password: str | bytes | None = None
    ssl_version: int | str | None = None
    ssl_minimum_version: typing.Any = None
    ssl_maximum_version: typing.Any = None
    assert_hostname: bool | str | None = None
    assert_fingerprint: str | None = None
    server_hostname: str | None = None
    connection_kwargs: typing.Mapping[str, typing.Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if _is_missing_version(self.config_version):
            raise ConfigHandoffError(
                "A configuration handoff generation requires a non-empty "
                "'config_version' (or 'version'); refusing to enable or "
                "update configuration handoff with an incomplete config."
            )
        extra = dict(self.connection_kwargs or {})
        object.__setattr__(self, "connection_kwargs", types.MappingProxyType(extra))

    @property
    def version(self) -> typing.Any:
        """Alias for config_version for callers that use 'version'."""
        return self.config_version

    @classmethod
    def from_mapping(cls, data: typing.Mapping[str, typing.Any]) -> ConnectionConfig:
        """Build a snapshot from a mapping, accepting both config_version
        and version as the generation identifier."""
        values = dict(data)
        nested_kwargs = values.pop("connection_kwargs", None)

        version: typing.Any = None
        for key in _VERSION_KEYS:
            if key in values:
                version = values.pop(key)
                break

        known = {item.name for item in fields(cls)}
        kwargs: dict[str, typing.Any] = {}
        extra: dict[str, typing.Any] = dict(nested_kwargs or {})
        for key, value in values.items():
            if key in known and key != "config_version":
                kwargs[key] = value
            else:
                extra[key] = value

        return cls(config_version=version, connection_kwargs=extra, **kwargs)

    @classmethod
    def coerce(
        cls,
        config: (
            ConnectionConfig | typing.Mapping[str, typing.Any] | typing.Any | None
        ) = None,
        **overrides: typing.Any,
    ) -> ConnectionConfig:
        """Coerce a config object/mapping (and optional keyword overrides)
        into an immutable ConnectionConfig.

        A bare non-mapping value is interpreted as the config_version.
        """
        if isinstance(config, ConnectionConfig):
            if not overrides:
                return config
            data = {
                name: getattr(config, name)
                for name in (
                    item.name
                    for item in fields(config)
                    if item.name != "connection_kwargs"
                )
            }
            data["connection_kwargs"] = dict(config.connection_kwargs)
            data.update(overrides)
            return cls.from_mapping(data)

        if isinstance(config, typing.Mapping):
            data = dict(config)
            data.update(overrides)
            return cls.from_mapping(data)

        # Duck-typed configuration object (e.g. a small fixture/config class
        # exposing config_version/version and CA keyword attributes).
        if config is not None and not isinstance(
            config, (str, bytes, int, float, bool)
        ):
            version = getattr(config, "config_version", None)
            if _is_missing_version(version):
                version = getattr(config, "version", None)
            if not _is_missing_version(version):
                data = {
                    key: getattr(config, key)
                    for key in ("config_version", *SECURITY_CONFIG_KEYS)
                    if hasattr(config, key)
                }
                data["config_version"] = version
                data.update(overrides)
                return cls.from_mapping(data)

        if config is not None:
            # Allow ConnectionConfig.coerce(2) / handoff("v2").
            data = {"config_version": config}
            data.update(overrides)
            return cls.from_mapping(data)

        if not overrides:
            raise ConfigHandoffError(
                "Cannot enable configuration handoff without an initial "
                "configuration: provide a ConnectionConfig, a mapping with "
                "'config_version', or config_version=."
            )
        return cls.from_mapping(overrides)

    def security_kwargs(self) -> dict[str, typing.Any]:
        """Return the non-empty security keywords for a new connection."""
        result: dict[str, typing.Any] = {}
        for key in SECURITY_CONFIG_KEYS:
            value = getattr(self, key, None)
            if value is not None:
                result[key] = value
        for key, value in self.connection_kwargs.items():
            result.setdefault(key, value)
        return result

    def __repr__(self) -> str:
        return f"{type(self).__name__}(config_version={self.config_version!r})"


class ConfigHandoff:
    """Thread-safe coordinator for configuration generations of a pool.

    A pool owns one handoff coordinator. The active snapshot is swapped
    atomically by handoff(); connections already checked out keep the
    version they were stamped with, while connections created afterwards use
    the new snapshot.
    """

    def __init__(
        self,
        initial: (
            ConnectionConfig | typing.Mapping[str, typing.Any] | typing.Any | None
        ) = None,
        **initial_kwargs: typing.Any,
    ) -> None:
        self._lock = threading.RLock()
        self._current: ConnectionConfig | None = None
        if initial is not None or initial_kwargs:
            self._current = ConnectionConfig.coerce(initial, **initial_kwargs)

    @property
    def current(self) -> ConnectionConfig | None:
        """The active snapshot, or None before the first handoff when the
        coordinator was created empty."""
        with self._lock:
            return self._current

    @property
    def config_version(self) -> typing.Any:
        """Version identifier of the active generation (None if unset)."""
        current = self.current
        return None if current is None else current.config_version

    @property
    def version(self) -> typing.Any:
        """Alias for config_version."""
        return self.config_version

    def handoff(
        self,
        config: (
            ConnectionConfig | typing.Mapping[str, typing.Any] | typing.Any | None
        ) = None,
        **kwargs: typing.Any,
    ) -> ConnectionConfig:
        """Switch to a new configuration generation and return its snapshot.

        The new configuration is fully validated before the active snapshot
        is replaced, so a missing/invalid item leaves the previous generation
        in charge.
        """
        new_config = ConnectionConfig.coerce(config, **kwargs)
        with self._lock:
            self._current = new_config
        return new_config

    # Descriptive aliases for the same state transition.
    update = handoff
    rotate = handoff
    apply = handoff
    switch = handoff
    replace = handoff
    set_config = handoff
    update_config = handoff
    apply_config = handoff
    change_config = handoff
    handoff_config = handoff

    def is_current(self, conn: typing.Any) -> bool:
        """Return whether conn belongs to the active generation.

        Connections without a version marker are treated as unknown/older
        generations (fail-closed). When no generation is active yet, every
        connection is considered current so the pool behaves as if the
        feature were absent.
        """
        current = self.current
        if current is None:
            return True
        recorded = connection_config_version(conn)
        if recorded is _UNVERSIONED:
            return False
        return recorded == current.config_version

    def __call__(
        self,
        config: (
            ConnectionConfig | typing.Mapping[str, typing.Any] | typing.Any | None
        ) = None,
        **kwargs: typing.Any,
    ) -> ConnectionConfig:
        """Allow pool.handoff(new_config) when the coordinator is exposed
        under the handoff attribute."""
        return self.handoff(config, **kwargs)

    def __repr__(self) -> str:
        return f"{type(self).__name__}(current={self.config_version!r})"


def coerce_connection_config(
    config: ConnectionConfig | typing.Mapping[str, typing.Any] | typing.Any | None,
    **kwargs: typing.Any,
) -> ConnectionConfig:
    """Coerce a configuration description into a ConnectionConfig."""
    return ConnectionConfig.coerce(config, **kwargs)


def coerce_config_handoff(
    spec: (
        ConfigHandoff
        | ConnectionConfig
        | typing.Mapping[str, typing.Any]
        | bool
        | typing.Any
        | None
    ),
    config_version: typing.Any = None,
) -> ConfigHandoff | None:
    """Resolve the optional config_handoff pool parameter.

    None/False disables the feature (default urllib3 behavior); a
    ConfigHandoff is shared as-is; a ConnectionConfig/mapping/bare version
    seeds a coordinator; True enables the feature but requires
    config_version (or a version inside a mapping) so a bare flag cannot
    enable an incomplete configuration.
    """
    if spec is None:
        if config_version is not None:
            return ConfigHandoff(ConnectionConfig(config_version=config_version))
        return None

    if spec is False:
        return None

    if isinstance(spec, ConfigHandoff):
        return spec

    if spec is True:
        if _is_missing_version(config_version):
            raise ConfigHandoffError(
                "config_handoff=True enables configuration handoff but no "
                "initial 'config_version' was provided; pass a complete "
                "ConnectionConfig/mapping or config_version=<version>."
            )
        return ConfigHandoff(ConnectionConfig(config_version=config_version))

    if isinstance(spec, (ConnectionConfig, typing.Mapping)) or not isinstance(
        spec, bool
    ):
        overrides: dict[str, typing.Any] = {}
        if config_version is not None:
            overrides["config_version"] = config_version
        return ConfigHandoff(ConnectionConfig.coerce(spec, **overrides))

    raise ConfigHandoffError(f"Unsupported config_handoff specification: {spec!r}")


def handoff_pool_config(
    pool: HTTPConnectionPool,
    config: (
        ConnectionConfig | typing.Mapping[str, typing.Any] | typing.Any | None
    ) = None,
    **kwargs: typing.Any,
) -> ConnectionConfig:
    """Apply a new configuration generation to pool.

    Works with pools created with or without an explicit handoff spec: the
    first explicit handoff call opts the pool into generation tracking.
    """
    return pool.handoff_config(config, **kwargs)


# Compatibility aliases for the vocabulary used by configuration-rotation
# callers and tests. ConnectionConfig is the per-generation snapshot (often
# referred to as the "config version" or "security/CA config"); ConfigHandoff
# is the coordinator that tracks the active generation.
ConfigVersion = ConnectionConfig
SecurityConfig = ConnectionConfig
CAConfig = ConnectionConfig
PoolConfig = ConnectionConfig
HandoffConfig = ConnectionConfig
ConnectionConfiguration = ConnectionConfig
ConfigurationHandoff = ConfigHandoff
ConfigHandoffManager = ConfigHandoff
ConfigHandover = ConfigHandoff
ConfigManager = ConfigHandoff
ConfigurationManager = ConfigHandoff
HandoverConfig = ConnectionConfig
