from __future__ import annotations

from collections.abc import Callable
from collections.abc import Iterable
from collections.abc import Mapping
from collections.abc import Sequence
import dataclasses
import inspect
import types
from typing import Any
from typing import cast
from typing import Final
from typing import TYPE_CHECKING
from typing import TypeAlias
import warnings

from . import _tracing
from ._callers import _multicall
from ._compat import DistFacade
from ._hooks import _HookImplFunction
from ._hooks import _Namespace
from ._hooks import _Plugin
from ._hooks import _SubsetHookCaller
from ._hooks import HookCaller
from ._hooks import HookImpl
from ._hooks import HookimplOpts
from ._hooks import HookRelay
from ._hooks import HookspecOpts
from ._hooks import normalize_hookimpl_opts
from ._inventory import _make_explanation
from ._inventory import PluginEvent
from ._inventory import PluginExplanation
from ._inventory import PluginInventory
from ._inventory import PluginRecord
from ._inventory import PluginState
from ._result import Result


if TYPE_CHECKING:
    import importlib.metadata


_BeforeTrace: TypeAlias = Callable[[str, Sequence[HookImpl], Mapping[str, Any]], None]
_AfterTrace: TypeAlias = Callable[
    [Result[Any], str, Sequence[HookImpl], Mapping[str, Any]], None
]


def _warn_for_function(warning: Warning, function: Callable[..., object]) -> None:
    func = cast(types.FunctionType, function)
    warnings.warn_explicit(
        warning,
        type(warning),
        lineno=func.__code__.co_firstlineno,
        filename=func.__code__.co_filename,
    )


_ABSENT: Final = object()


@dataclasses.dataclass
class _Registration:
    """Internal bookkeeping for one registration occurrence."""

    id: int
    name: str
    plugin: _Plugin
    hooks: tuple[str, ...]
    verified_hooks: tuple[str, ...]
    created_seq: int | None = None
    ended_seq: int | None = None
    ended_reason: str | None = None
    replaces: int | None = None
    replaced_by: int | None = None


def _instance_dict(obj: object) -> dict[str, Any]:
    """Return ``obj``'s own ``__dict__``, without going through ``getattr``."""
    try:
        instance_dict = object.__getattribute__(obj, "__dict__")
    except AttributeError:
        return {}
    return instance_dict if isinstance(instance_dict, dict) else {}


def _static_hook_attr(
    obj: object, name: str
) -> tuple[object, Callable[..., object]] | None:
    """Return ``(marker_holder, function)`` for ``name`` on ``obj``, else None.

    Lookup avoids ``getattr()`` so that properties, ``cached_property`` and
    other descriptors are skipped instead of being evaluated -- hooks provided
    through such a descriptor (or only through ``__getattr__``) are not
    supported. Only plain functions, :class:`classmethod`, :class:`staticmethod`
    and already-bound :class:`~types.MethodType` objects are hookable.

    ``marker_holder`` is the object that may carry the hookimpl/hookspec
    options: the ``classmethod``/``staticmethod`` wrapper when the marker was
    applied above it, the underlying function otherwise. ``function`` is bound
    exactly the way ``getattr()`` would have bound it.
    """
    if not (inspect.isclass(obj) or inspect.ismodule(obj)):
        # Values stored on the instance itself -- in ``__dict__`` or in a
        # ``__slots__`` slot -- are handed out by ``getattr()`` as they are,
        # bypassing the descriptor protocol, so they must not be bound here.
        value = _instance_dict(obj).get(name, _ABSENT)
        if value is _ABSENT:
            slot = inspect.getattr_static(obj, name, None)
            if isinstance(slot, types.MemberDescriptorType):
                # Reading a slot runs no user code.
                try:
                    value = slot.__get__(obj, type(obj))
                except AttributeError:
                    value = _ABSENT
        if value is not _ABSENT:
            if isinstance(value, types.MethodType):
                return value.__func__, value
            if inspect.isfunction(value):
                return value, value
            return None

    static: object = inspect.getattr_static(obj, name, None)
    if isinstance(static, staticmethod):
        return static, static.__func__
    if isinstance(static, classmethod):
        owner = obj if inspect.isclass(obj) else type(obj)
        return static, cast(Callable[..., object], static.__get__(owner, owner))
    if isinstance(static, types.MethodType):
        return static.__func__, static
    if inspect.isfunction(static):
        if inspect.isclass(obj) or inspect.ismodule(obj):
            return static, static
        return static, static.__get__(obj, type(obj))
    return None


def _get_marker_opts(holder: object, attrname: str) -> dict[str, Any] | None:
    """Read marker options from ``holder``, falling back to ``__func__``."""
    opts = getattr(holder, attrname, None)
    if opts is not None:
        return opts if isinstance(opts, dict) else None
    func = getattr(holder, "__func__", None)
    if func is not None:
        opts = getattr(func, attrname, None)
        if opts is not None:
            return opts if isinstance(opts, dict) else None
    return None


class PluginValidationError(Exception):
    """Plugin failed validation.

    :param plugin: The plugin which failed validation.
    :param message: Error message.
    """

    def __init__(self, plugin: _Plugin, message: str) -> None:
        super().__init__(message)
        #: The plugin which failed validation.
        self.plugin = plugin


class PluginManager:
    """Core class which manages registration of plugin objects and 1:N hook
    calling.

    You can register new hooks by calling :meth:`add_hookspecs(module_or_class)
    <PluginManager.add_hookspecs>`.

    You can register plugin objects (which contain hook implementations) by
    calling :meth:`register(plugin) <PluginManager.register>`.

    For debugging purposes you can call :meth:`PluginManager.enable_tracing`
    which will subsequently send debug information to the trace helper.

    :param project_name:
        The short project name. Prefer snake case. Make sure it's unique!
    """

    def __init__(self, project_name: str) -> None:
        #: The project name.
        self.project_name: Final = project_name
        self._name2plugin: Final[dict[str, _Plugin]] = {}
        self._name2dist: Final[dict[str, importlib.metadata.Distribution]] = {}
        # Registration history. Kept as plain dicts/lists so appending it never
        # builds an inventory; PluginInventory is assembled on demand only.
        self._registrations: dict[int, _Registration] = {}
        self._registration_events: list[PluginEvent] = []
        self._name_registration: dict[str, int] = {}
        self._registration_sequence = 0
        self._registration_id_sequence = 0
        #: The "hook relay", used to call a hook on all registered plugins.
        #: See :ref:`calling`.
        self.hook: Final = HookRelay()
        #: The tracing entry point. See :ref:`tracing`.
        self.trace: Final[_tracing.TagTracerSub] = _tracing.TagTracer().get(
            "pluginmanage"
        )
        self._inner_hookexec = _multicall

    def _hookexec(
        self,
        hook_name: str,
        methods: Sequence[HookImpl],
        kwargs: Mapping[str, object],
        firstresult: bool,
    ) -> object | list[object]:
        # called from all hookcaller instances.
        # enable_tracing will set its own wrapping function at self._inner_hookexec
        return self._inner_hookexec(hook_name, methods, kwargs, firstresult)

    def _next_registration_id(self) -> int:
        self._registration_id_sequence += 1
        return self._registration_id_sequence

    def _next_event_sequence(self) -> int:
        self._registration_sequence += 1
        return self._registration_sequence

    def _record_event(
        self,
        kind: str,
        name: str,
        *,
        registration_id: int | None = None,
        plugin: _Plugin | None = None,
        hook_name: str | None = None,
        previous_registration_id: int | None = None,
        reason: str | None = None,
        message: str = "",
    ) -> PluginEvent:
        event = PluginEvent(
            sequence=self._next_event_sequence(),
            kind=kind,
            name=name,
            registration_id=registration_id,
            plugin=plugin,
            hook_name=hook_name,
            previous_registration_id=previous_registration_id,
            reason=reason,
            message=message,
        )
        self._registration_events.append(event)
        return event

    def _registration_for(self, name: str, plugin: _Plugin) -> _Registration | None:
        registration = self._registrations.get(self._name_registration.get(name, -1))
        if registration is None:
            return None
        if registration.plugin is not plugin or registration.name != name:
            return None
        return registration

    def register(self, plugin: _Plugin, name: str | None = None) -> str | None:
        """Register a plugin and return its name.

        :param name:
            The name under which to register the plugin. If not specified, a
            name is generated using :func:`get_canonical_name`.

        :returns:
            The plugin name. If the name is blocked from registering, returns
            ``None``.

        If the plugin is already registered, raises a :exc:`ValueError`.
        """
        if plugin is None:
            # Registering a `None` plugin causes problems (#731). However, some
            # users are doing it, so can't error out (#749). Just ignore
            # instead.
            return None

        plugin_name = name or self.get_canonical_name(plugin)

        if plugin_name in self._name2plugin:
            if self._name2plugin.get(plugin_name, -1) is None:
                # blocked plugin, return None to indicate no registration
                self._record_event(
                    "register_blocked",
                    plugin_name,
                    plugin=plugin,
                    reason="blocked",
                    message=(
                        f"Registration of plugin {plugin_name!r} was blocked by "
                        "the plugin manager."
                    ),
                )
                return None
            raise ValueError(
                "Plugin name already registered: "
                f"{plugin_name}={plugin}\n{self._name2plugin}"
            )

        if plugin in self._name2plugin.values():
            raise ValueError(
                "Plugin already registered under a different name: "
                f"{plugin_name}={plugin}\n{self._name2plugin}"
            )

        # Validate every hookimpl before changing any state, so a plugin that
        # fails validation leaves the manager untouched.
        hookimpls: list[tuple[str, HookImpl, bool]] = []
        for attr_name in dir(plugin):
            hookimpl_opts = self.parse_hookimpl_opts(plugin, attr_name)
            if hookimpl_opts is not None:
                normalize_hookimpl_opts(hookimpl_opts)
                found = _static_hook_attr(plugin, attr_name)
                # Only reachable when a subclass overrode parse_hookimpl_opts
                # to claim an attribute pluggy cannot bind.
                assert found is not None, (
                    f"{plugin!r}.{attr_name} is not a hookable attribute"
                )
                method: _HookImplFunction[object] = found[1]
                hookimpl = HookImpl(
                    plugin,
                    plugin_name,
                    method,
                    hookimpl_opts,
                    is_staticmethod=isinstance(found[0], staticmethod),
                )
                hook_name = hookimpl_opts.get("specname") or attr_name
                hook: HookCaller | None = getattr(self.hook, hook_name, None)
                verified = False
                if hook is not None and hook.has_spec():
                    self._verify_hook(hook, hookimpl)
                    verified = True
                hookimpls.append((hook_name, hookimpl, verified))

        previous_registration_id = self._name_registration.get(plugin_name)
        registration_id = self._next_registration_id()
        registration = _Registration(
            id=registration_id,
            name=plugin_name,
            plugin=plugin,
            hooks=tuple(hook_name for hook_name, _, _ in hookimpls),
            verified_hooks=(),
            replaces=previous_registration_id,
        )
        self._name2plugin[plugin_name] = plugin
        self._registrations[registration_id] = registration
        self._name_registration[plugin_name] = registration_id
        if previous_registration_id is not None:
            previous_registration = self._registrations[previous_registration_id]
            previous_registration.replaced_by = registration_id
            self._record_event(
                "replaced",
                plugin_name,
                registration_id=previous_registration_id,
                plugin=previous_registration.plugin,
                reason="replaced",
                message=(
                    f"Plugin {plugin_name!r} registration "
                    f"{previous_registration_id} was replaced by "
                    f"registration {registration_id}."
                ),
            )
        for hook_name, hookimpl, verified in hookimpls:
            hook = getattr(self.hook, hook_name, None)
            if hook is None:
                hook = HookCaller(hook_name, self._hookexec)
                setattr(self.hook, hook_name, hook)
            elif not verified and hook.has_spec():
                # An earlier impl's historic replay added this spec after the
                # first pass. Failing here leaves the plugin partially
                # registered, but only user code during replay can get here.
                self._verify_hook(hook, hookimpl)
            hook._maybe_apply_history(hookimpl)
            hook._add_hookimpl(hookimpl)
        callable_hooks = tuple(
            name
            for name in dict.fromkeys(hook_name for hook_name, _, _ in hookimpls)
            if (hook := getattr(self.hook, name, None)) is not None and hook.has_spec()
        )
        registration.verified_hooks = callable_hooks
        registration_event = PluginEvent(
            sequence=self._next_event_sequence(),
            kind="registered",
            name=plugin_name,
            registration_id=registration_id,
            plugin=plugin,
            previous_registration_id=previous_registration_id,
            reason="callable" if callable_hooks else None,
            message=f"Plugin {plugin_name!r} was registered.",
        )
        registration.created_seq = registration_event.sequence
        self._registration_events.append(registration_event)
        implemented_hooks = tuple(
            dict.fromkeys(hook_name for hook_name, _, _ in hookimpls)
        )
        missing_hooks = tuple(
            name for name in implemented_hooks if name not in callable_hooks
        )
        for hook_name in missing_hooks:
            self._record_event(
                "missing_hookspec",
                plugin_name,
                registration_id=registration_id,
                plugin=plugin,
                hook_name=hook_name,
                reason="missing_hookspec",
                message=(
                    f"Hook {hook_name!r} of plugin {plugin_name!r} has no "
                    "hook specification."
                ),
            )
        if not implemented_hooks:
            self._record_event(
                "no_hooks",
                plugin_name,
                registration_id=registration_id,
                plugin=plugin,
                reason="no_hooks",
                message=f"Plugin {plugin_name!r} has no hook implementations.",
            )
        return plugin_name

    def parse_hookimpl_opts(self, plugin: _Plugin, name: str) -> HookimplOpts | None:
        """Try to obtain a hook implementation from an item with the given name
        in the given plugin which is being searched for hook impls.

        :returns:
            The parsed hookimpl options, or None to skip the given item.

        This method can be overridden by ``PluginManager`` subclasses to
        customize how hook implementation are picked up. By default, returns the
        options for items decorated with :class:`HookimplMarker`.

        Discovery uses :func:`inspect.getattr_static` so properties and other
        descriptors are not executed. Only functions, classmethods,
        staticmethods, and bound methods are considered.
        """
        found = _static_hook_attr(plugin, name)
        if found is None:
            return None
        return cast(
            HookimplOpts | None,
            _get_marker_opts(found[0], self.project_name + "_impl"),
        )

    def unregister(
        self, plugin: _Plugin | None = None, name: str | None = None
    ) -> Any | None:
        """Unregister a plugin and all of its hook implementations.

        The plugin can be specified either by the plugin object or the plugin
        name. If both are specified, they must agree.

        Returns the unregistered plugin, or ``None`` if not found.

        :raises TypeError:
            If neither ``plugin`` nor ``name`` is given.
        :raises ValueError:
            If ``plugin`` is given but is not registered.
        """
        return self._unregister(plugin, name, reason="unregistered")

    def _unregister(
        self,
        plugin: _Plugin | None = None,
        name: str | None = None,
        *,
        reason: str = "unregistered",
    ) -> Any | None:
        if name is None:
            if plugin is None:
                raise TypeError("one of name or plugin needs to be specified")
            name = self.get_name(plugin)
            if name is None:
                raise ValueError("plugin is not registered")

        if plugin is None:
            plugin = self.get_plugin(name)
            if plugin is None:
                return None
        else:
            # Both given: hook callers are looked up by plugin but the registry
            # entry is removed by name, so they must refer to the same plugin.
            registered_plugin = self._name2plugin.get(name)
            registered_name = self.get_name(plugin)
            if (registered_plugin is not None and registered_plugin is not plugin) or (
                registered_name is not None and registered_name != name
            ):
                raise ValueError(
                    f"Plugin name {name!r} and plugin {plugin!r} do not agree"
                    f" (name is registered to {registered_plugin!r},"
                    f" plugin is registered as {registered_name!r})"
                )

        registration = (
            self._registration_for(name, plugin)
            if self._name2plugin.get(name) is plugin
            else None
        )
        hookcallers = self.get_hookcallers(plugin)
        if hookcallers:
            for hookcaller in hookcallers:
                hookcaller._remove_plugin(plugin)

        if not self.is_blocked(name):
            self._name2plugin.pop(name, None)
        self._name2dist.pop(name, None)

        if registration is not None:
            event = self._record_event(
                reason,
                name,
                registration_id=registration.id,
                plugin=plugin,
                reason=reason,
                message=(
                    f"Plugin {name!r} was "
                    + ("blocked." if reason == "blocked" else "unregistered.")
                ),
            )
            registration.ended_seq = event.sequence
            registration.ended_reason = reason

        return plugin

    def set_blocked(self, name: str) -> None:
        """Block registrations of the given name, unregister if already registered."""
        was_blocked = self.is_blocked(name)
        previous_registration_id = self._name_registration.get(name)
        previous_event_count = len(self._registration_events)
        # Keep using the public method so subclasses overriding unregister()
        # still observe the removal.
        self.unregister(name=name)
        self._name2plugin[name] = None
        new_events = self._registration_events[previous_event_count:]
        if new_events and new_events[-1].kind == "unregistered":
            # The removal happened because of blocking, not because the caller
            # explicitly unregistered the plugin.
            event = new_events[-1]
            self._registration_events[-1] = dataclasses.replace(
                event,
                kind="blocked",
                reason="blocked",
                message=f"Plugin {name!r} was blocked.",
            )
            registration = self._registrations.get(
                previous_registration_id if previous_registration_id else -1
            )
            if registration is not None:
                registration.ended_reason = "blocked"
        elif not was_blocked:
            self._record_event(
                "blocked",
                name,
                registration_id=previous_registration_id,
                reason="blocked",
                message=f"Plugin name {name!r} was blocked.",
            )

    def is_blocked(self, name: str) -> bool:
        """Return whether the given plugin name is blocked."""
        return name in self._name2plugin and self._name2plugin[name] is None

    def unblock(self, name: str) -> bool:
        """Unblocks a name.

        Returns whether the name was actually blocked.
        """
        if self._name2plugin.get(name, -1) is None:
            del self._name2plugin[name]
            registration_id = self._name_registration.get(name)
            self._record_event(
                "unblocked",
                name,
                registration_id=registration_id,
                reason="unblocked",
                message=f"Plugin name {name!r} was unblocked.",
            )
            return True
        return False

    def add_hookspecs(self, module_or_class: _Namespace) -> None:
        """Add new hook specifications defined in the given ``module_or_class``.

        Functions are recognized as hook specifications if they have been
        decorated with a matching :class:`HookspecMarker`.
        """
        names = []
        for name in dir(module_or_class):
            spec_opts = self.parse_hookspec_opts(module_or_class, name)
            if spec_opts is not None:
                hc: HookCaller | None = getattr(self.hook, name, None)
                if hc is None:
                    hc = HookCaller(name, self._hookexec, module_or_class, spec_opts)
                    setattr(self.hook, name, hc)
                else:
                    # Plugins registered this hook without knowing the spec.
                    hc.set_specification(module_or_class, spec_opts)
                    for hookfunction in hc.get_hookimpls():
                        self._verify_hook(hc, hookfunction)
                    registered_ids = set()
                    for hookfunction in hc.get_hookimpls():
                        registration_id = self._name_registration.get(
                            hookfunction.plugin_name
                        )
                        registration = self._registrations.get(
                            registration_id if registration_id is not None else -1
                        )
                        if (
                            registration is None
                            or registration.ended_seq is not None
                            or registration_id in registered_ids
                        ):
                            continue
                        assert registration_id is not None
                        registered_ids.add(registration_id)
                        registration.verified_hooks = tuple(
                            dict.fromkeys((*registration.verified_hooks, name))
                        )
                        self._record_event(
                            "hookspec_registered",
                            hookfunction.plugin_name,
                            registration_id=registration_id,
                            plugin=hookfunction.plugin,
                            hook_name=name,
                            message=(
                                f"Hookspec {name!r} was added for plugin "
                                f"{hookfunction.plugin_name!r}."
                            ),
                        )
                names.append(name)

        if not names:
            raise ValueError(
                f"did not find any {self.project_name!r} hooks in {module_or_class!r}"
            )

    def parse_hookspec_opts(
        self, module_or_class: _Namespace, name: str
    ) -> HookspecOpts | None:
        """Try to obtain a hook specification from an item with the given name
        in the given module or class which is being searched for hook specs.

        :returns:
            The parsed hookspec options for defining a hook, or None to skip the
            given item.

        This method can be overridden by ``PluginManager`` subclasses to
        customize how hook specifications are picked up. By default, returns the
        options for items decorated with :class:`HookspecMarker`.

        Discovery uses :func:`inspect.getattr_static` so properties and other
        descriptors are not executed. Only functions, classmethods,
        staticmethods, and bound methods are considered.
        """
        found = _static_hook_attr(module_or_class, name)
        if found is None:
            return None
        return cast(
            HookspecOpts | None,
            _get_marker_opts(found[0], self.project_name + "_spec"),
        )

    def get_plugins(self) -> set[Any]:
        """Return a set of all registered plugin objects."""
        return {x for x in self._name2plugin.values() if x is not None}

    def is_registered(self, plugin: _Plugin) -> bool:
        """Return whether the plugin is already registered."""
        return any(plugin == val for val in self._name2plugin.values())

    def get_canonical_name(self, plugin: _Plugin) -> str:
        """Return a canonical name for a plugin object.

        Note that a plugin may be registered under a different name
        specified by the caller of :meth:`register(plugin, name) <register>`.
        To obtain the name of a registered plugin use :meth:`get_name(plugin)
        <get_name>` instead.
        """
        name: str | None = getattr(plugin, "__name__", None)
        return name or str(id(plugin))

    def get_plugin(self, name: str) -> Any | None:
        """Return the plugin registered under the given name, if any."""
        return self._name2plugin.get(name)

    def has_plugin(self, name: str) -> bool:
        """Return whether a plugin with the given name is registered."""
        return self.get_plugin(name) is not None

    def get_name(self, plugin: _Plugin) -> str | None:
        """Return the name the plugin is registered under, or ``None`` if
        is isn't."""
        for name, val in self._name2plugin.items():
            if plugin == val:
                return name
        return None

    def _verify_hook(self, hook: HookCaller, hookimpl: HookImpl) -> None:
        if hook.is_historic() and (hookimpl.hookwrapper or hookimpl.wrapper):
            raise PluginValidationError(
                hookimpl.plugin,
                f"Plugin {hookimpl.plugin_name!r}\nhook {hook.name!r}\n"
                "historic incompatible with yield/wrapper/hookwrapper",
            )

        assert hook.spec is not None
        if hook.spec.warn_on_impl:
            _warn_for_function(hook.spec.warn_on_impl, hookimpl.function)

        # positional arg checking
        notinspec = set(hookimpl.argnames) - (
            set(hook.spec.argnames) | set(hook.spec.kwargnames)
        )
        if notinspec:
            raise PluginValidationError(
                hookimpl.plugin,
                f"Plugin {hookimpl.plugin_name!r} for hook {hook.name!r}\n"
                f"hookimpl definition: {_formatdef(hookimpl.function)}\n"
                f"Argument(s) {notinspec} are declared in the hookimpl but "
                "can not be found in the hookspec",
            )

        if hook.spec.warn_on_impl_args:
            for hookimpl_argname in hookimpl.argnames + hookimpl.kwargnames:
                argname_warning = hook.spec.warn_on_impl_args.get(hookimpl_argname)
                if argname_warning is not None:
                    _warn_for_function(argname_warning, hookimpl.function)

        if (
            hookimpl.wrapper or hookimpl.hookwrapper
        ) and not inspect.isgeneratorfunction(hookimpl.function):
            raise PluginValidationError(
                hookimpl.plugin,
                f"Plugin {hookimpl.plugin_name!r} for hook {hook.name!r}\n"
                f"hookimpl definition: {_formatdef(hookimpl.function)}\n"
                "Declared as wrapper=True or hookwrapper=True "
                "but function is not a generator function",
            )

        if hookimpl.wrapper and hookimpl.hookwrapper:
            raise PluginValidationError(
                hookimpl.plugin,
                f"Plugin {hookimpl.plugin_name!r} for hook {hook.name!r}\n"
                f"hookimpl definition: {_formatdef(hookimpl.function)}\n"
                "The wrapper=True and hookwrapper=True options are mutually exclusive",
            )

    def check_pending(self) -> None:
        """Verify that all hooks which have not been verified against a
        hook specification are optional, otherwise raise
        :exc:`PluginValidationError`."""
        for name in self.hook.__dict__:
            if name[0] == "_":
                continue
            hook: HookCaller = getattr(self.hook, name)
            if not hook.has_spec():
                for hookimpl in hook.get_hookimpls():
                    if not hookimpl.optionalhook:
                        raise PluginValidationError(
                            hookimpl.plugin,
                            f"unknown hook {name!r} in plugin {hookimpl.plugin!r}",
                        )

    def load_setuptools_entrypoints(self, group: str, name: str | None = None) -> int:
        """Load modules from querying the specified setuptools ``group``.

        :param group:
            Entry point group to load plugins.
        :param name:
            If given, loads only plugins with the given ``name``.

        :return:
            The number of plugins loaded by this call.
        """
        import importlib.metadata

        count = 0
        for dist in list(importlib.metadata.distributions()):
            for ep in dist.entry_points:
                if (
                    ep.group != group
                    or (name is not None and ep.name != name)
                    # already registered
                    or self.has_plugin(ep.name)
                    or self.is_blocked(ep.name)
                ):
                    continue
                plugin = ep.load()
                plugin_name = self.register(plugin, name=ep.name)
                if plugin_name is None:
                    continue
                self._name2dist[plugin_name] = dist
                count += 1
        return count

    def list_plugin_distinfo(self) -> list[tuple[_Plugin, DistFacade]]:
        """Return a list of (plugin, distinfo) pairs for all
        setuptools-registered plugins.

        .. note::
            The distinfo objects are wrapped with :class:`~pluggy._compat.DistFacade`
            for backward compatibility with the legacy pkg_resources API.
            Prefer :meth:`list_plugin_distributions` for raw
            :class:`importlib.metadata.Distribution` objects.
        """
        from ._compat import DistFacade

        return [
            (plugin, DistFacade(dist))
            for plugin, dist in self.list_plugin_distributions()
        ]

    def list_plugin_distributions(
        self,
    ) -> list[tuple[_Plugin, importlib.metadata.Distribution]]:
        """Return a list of (plugin, distribution) pairs for all plugins
        loaded via entry points.

        .. versionadded:: 1.7
        """
        return [
            (self._name2plugin[name], dist) for name, dist in self._name2dist.items()
        ]

    def list_name_plugin(self) -> list[tuple[str, _Plugin]]:
        """Return a list of (name, plugin) pairs for all registered plugins."""
        return list(self._name2plugin.items())

    def _implementation_snapshot(
        self,
    ) -> dict[str, tuple[list[HookImpl], set[str], set[str]]]:
        """Group current implementations by registration name.

        Only called while building an inventory or explanation, never from a
        hook call.
        """
        snapshot: dict[str, tuple[list[HookImpl], set[str], set[str]]] = {}
        for hookcaller in self.hook.__dict__.values():
            if not isinstance(hookcaller, HookCaller):
                continue
            callable_hook = hookcaller.has_spec()
            for hookimpl in hookcaller.get_hookimpls():
                plugin_name = hookimpl.plugin_name
                if plugin_name not in snapshot:
                    snapshot[plugin_name] = ([], set(), set())
                implementations, callable_hooks, missing_hooks = snapshot[plugin_name]
                implementations.append(hookimpl)
                if callable_hook:
                    callable_hooks.add(hookcaller.name)
                else:
                    missing_hooks.add(hookcaller.name)
        return snapshot

    def _record_for_registration(
        self,
        registration: _Registration,
        snapshot: Mapping[str, tuple[list[HookImpl], set[str], set[str]]],
    ) -> PluginRecord:
        name = registration.name
        current_plugin = self._name2plugin.get(name)
        is_active = (
            current_plugin is not None
            and current_plugin is registration.plugin
            and registration.ended_seq is None
        )

        if (
            registration.replaced_by is not None
            or self._name_registration.get(name) != registration.id
        ):
            state = PluginState.REPLACED
            active = False
        elif self.is_blocked(name):
            state = PluginState.BLOCKED
            active = False
        elif not is_active:
            state = PluginState.UNREGISTERED
            active = False
        else:
            active = True
            implementations, callable_hooks, missing_hooks = snapshot.get(
                name, ([], set(), set())
            )
            if callable_hooks:
                state = PluginState.CALLABLE
            elif implementations:
                state = PluginState.MISSING_HOOKSPEC
            else:
                state = PluginState.NO_HOOKS

        if active:
            implementations, callable_hooks, missing_hooks = snapshot.get(
                name, ([], set(), set())
            )
            hookimpls = tuple(implementations)
            callable_hook_names = tuple(sorted(callable_hooks))
            missing_hook_names = tuple(sorted(missing_hooks))
        else:
            hookimpls = ()
            callable_hook_names = registration.verified_hooks
            missing_hook_names = tuple(
                hook_name
                for hook_name in registration.hooks
                if hook_name not in registration.verified_hooks
            )

        return PluginRecord(
            name=name,
            plugin=registration.plugin,
            registration_id=registration.id,
            state=state,
            callable=state is PluginState.CALLABLE,
            hookimpls=hookimpls,
            hook_names=registration.hooks,
            callable_hooks=callable_hook_names,
            missing_hookspecs=missing_hook_names,
            replaces=registration.replaces,
            replaced_by=registration.replaced_by,
            ended_reason=registration.ended_reason,
            created_seq=registration.created_seq,
            ended_seq=registration.ended_seq,
            active=active,
        )

    def _build_plugin_inventory(self) -> PluginInventory:
        """Assemble a fresh inventory snapshot.

        This is deliberately explicit: ordinary hook calls never reach this
        method, so they pay no inventory cost.
        """
        snapshot = self._implementation_snapshot()
        entries = tuple(
            self._record_for_registration(registration, snapshot)
            for registration in self._registrations.values()
        )
        current: dict[str, PluginRecord] = {}
        names = list(self._name_registration)
        names.extend(
            name for name in self._name2plugin if name not in self._name_registration
        )
        for name in names:
            registration_id = self._name_registration.get(name)
            if registration_id is None:
                current[name] = PluginRecord(
                    name=name,
                    plugin=None,
                    registration_id=None,
                    state=(
                        PluginState.BLOCKED
                        if self.is_blocked(name)
                        else PluginState.UNKNOWN
                    ),
                    callable=False,
                )
            else:
                current[name] = self._record_for_registration(
                    self._registrations[registration_id], snapshot
                )
        return PluginInventory(entries, current, self._registration_events)

    def plugin_inventory(self) -> PluginInventory:
        """Return an on-demand inventory of plugin states and history.

        The inventory distinguishes callable registrations from blocked names,
        explicitly unregistered plugins, registrations replaced by later name
        reuse, and plugins whose hooks still lack a hook specification. It is
        only built when this method (or one of its aliases) is called; regular
        hook calls do not generate it.
        """
        return self._build_plugin_inventory()

    def get_plugin_inventory(self) -> PluginInventory:
        """Alias for :meth:`plugin_inventory`."""
        return self.plugin_inventory()

    def plugin_audit(self) -> PluginInventory:
        """Alias for :meth:`plugin_inventory`."""
        return self.plugin_inventory()

    def callable_plugin_inventory(self) -> PluginInventory:
        """Alias for :meth:`plugin_inventory`."""
        return self.plugin_inventory()

    def plugin_roster(self) -> PluginInventory:
        """Alias for :meth:`plugin_inventory`."""
        return self.plugin_inventory()

    def list_plugin_inventory(self) -> list[PluginRecord]:
        """Return the current record for every known plugin name."""
        return list(self.plugin_inventory().current.values())

    def list_plugin_records(self) -> list[PluginRecord]:
        """Alias for :meth:`list_plugin_inventory`."""
        return self.list_plugin_inventory()

    def get_plugin_record(self, name: str) -> PluginRecord | None:
        """Return the current record for ``name``, or ``None``."""
        return self.plugin_inventory().get(name)

    def get_plugin_state(self, name: str) -> PluginState:
        """Return the current :class:`PluginState` for ``name``."""
        return self.explain_plugin(name).state

    def get_plugin_status(self, name: str) -> PluginState:
        """Alias for :meth:`get_plugin_state`."""
        return self.get_plugin_state(name)

    def plugin_status(self, name: str) -> PluginState:
        """Alias for :meth:`get_plugin_state`."""
        return self.get_plugin_state(name)

    def is_plugin_callable(self, name: str) -> bool:
        """Return whether ``name`` currently resolves to a callable plugin."""
        return self.explain_plugin(name).callable

    def get_callable_plugins(self) -> set[_Plugin]:
        """Return the set of plugin objects which are currently callable."""
        return set(self.plugin_inventory().callable_plugins)

    def list_callable_plugins(self) -> list[_Plugin]:
        """Return plugin objects which are currently callable, in name order."""
        return [
            record.plugin
            for record in self.plugin_inventory().callable
            if record.plugin is not None
        ]

    def list_callable_plugin_records(self) -> list[PluginRecord]:
        """Return records for plugins which are currently callable."""
        return list(self.plugin_inventory().callable)

    def explain_plugin(self, name: str) -> PluginExplanation:
        """Explain the current state of ``name`` and why it changed.

        The returned explanation contains every lifecycle and hookspec event
        for the name, linked by stable registration ids. When the name is
        callable again, :attr:`PluginExplanation.last_unavailable_reason`
        still reports the most recent reason it could not be called.
        """
        inventory = self.plugin_inventory()
        return _make_explanation(
            name, inventory.get(name), inventory.history(name)
        )

    def get_plugin_explanation(self, name: str) -> PluginExplanation:
        """Alias for :meth:`explain_plugin`."""
        return self.explain_plugin(name)

    def explain(self, name: str) -> PluginExplanation:
        """Alias for :meth:`explain_plugin`."""
        return self.explain_plugin(name)

    def plugin_history(self, name: str) -> list[PluginEvent]:
        """Return the ordered registration/hookspec events for ``name``."""
        return list(self.plugin_inventory().history(name))

    def get_plugin_history(self, name: str) -> list[PluginEvent]:
        """Alias for :meth:`plugin_history`."""
        return self.plugin_history(name)

    def registration_history(self, name: str) -> list[PluginEvent]:
        """Alias for :meth:`plugin_history`."""
        return self.plugin_history(name)

    def get_registration_history(self, name: str) -> list[PluginEvent]:
        """Alias for :meth:`plugin_history`."""
        return self.plugin_history(name)

    def why_plugin_unavailable(self, name: str) -> str | None:
        """Return why ``name`` cannot be called, or ``None`` if it can."""
        explanation = self.explain_plugin(name)
        return None if explanation.callable else explanation.reason

    def why_unavailable(self, name: str) -> str | None:
        """Alias for :meth:`why_plugin_unavailable`."""
        return self.why_plugin_unavailable(name)

    def get_plugin_reason(self, name: str) -> str:
        """Return the machine-readable reason for ``name``'s current state."""
        return self.explain_plugin(name).reason

    def explain_unavailable(self, name: str) -> str | None:
        """Alias for :meth:`why_plugin_unavailable`."""
        return self.why_plugin_unavailable(name)

    def last_unavailable_reason(self, name: str) -> str | None:
        """Return the most recent reason ``name`` could not be called."""
        return self.explain_plugin(name).last_unavailable_reason

    def get_last_unavailable_reason(self, name: str) -> str | None:
        """Alias for :meth:`last_unavailable_reason`."""
        return self.last_unavailable_reason(name)

    def get_hookcallers(self, plugin: _Plugin) -> list[HookCaller] | None:
        """Get all hook callers for the specified plugin.

        :returns:
            The hook callers, or ``None`` if ``plugin`` is not registered in
            this plugin manager.
        """
        if self.get_name(plugin) is None:
            return None
        hookcallers = []
        for hookcaller in self.hook.__dict__.values():
            if any(impl.plugin is plugin for impl in hookcaller.get_hookimpls()):
                hookcallers.append(hookcaller)
        return hookcallers

    def add_hookcall_monitoring(
        self, before: _BeforeTrace, after: _AfterTrace
    ) -> Callable[[], None]:
        """Add before/after tracing functions for all hooks.

        Returns an undo function which, when called, removes the added tracers.

        ``before(hook_name, hook_impls, kwargs)`` will be called ahead
        of all hook calls and receive a hookcaller instance, a list
        of HookImpl instances and the keyword arguments for the hook call.

        ``after(outcome, hook_name, hook_impls, kwargs)`` receives the
        same arguments as ``before`` but also a :class:`~pluggy.Result` object
        which represents the result of the overall hook call.
        """
        oldcall = self._inner_hookexec

        def traced_hookexec(
            hook_name: str,
            hook_impls: Sequence[HookImpl],
            caller_kwargs: Mapping[str, object],
            firstresult: bool,
        ) -> object | list[object]:
            before(hook_name, hook_impls, caller_kwargs)
            outcome = Result.from_call(
                lambda: oldcall(hook_name, hook_impls, caller_kwargs, firstresult)
            )
            after(outcome, hook_name, hook_impls, caller_kwargs)
            return outcome.get_result()

        self._inner_hookexec = traced_hookexec

        def undo() -> None:
            self._inner_hookexec = oldcall

        return undo

    def enable_tracing(self) -> Callable[[], None]:
        """Enable tracing of hook calls.

        Returns an undo function which, when called, removes the added tracing.
        """
        hooktrace = self.trace.root.get("hook")

        def before(
            hook_name: str, methods: Sequence[HookImpl], kwargs: Mapping[str, object]
        ) -> None:
            hooktrace.root.indent += 1
            hooktrace(hook_name, kwargs)

        def after(
            outcome: Result[object],
            hook_name: str,
            methods: Sequence[HookImpl],
            kwargs: Mapping[str, object],
        ) -> None:
            if outcome.exception is None:
                # The trailing {} ends the message: without it a dict result
                # would be listed as if it were the call's arguments.
                hooktrace("finish", hook_name, "-->", outcome.get_result(), {})
            hooktrace.root.indent -= 1

        return self.add_hookcall_monitoring(before, after)

    def subset_hook_caller(
        self, name: str, remove_plugins: Iterable[_Plugin]
    ) -> HookCaller:
        """Return a proxy :class:`~pluggy.HookCaller` for the named hook which
        calls all registered plugins except the ones from remove_plugins."""
        orig: HookCaller = getattr(self.hook, name)
        plugins_to_remove = set(remove_plugins)
        # Optimization: discard plugins to remove which don't actually implement
        # the hook, to make checks faster.
        plugins_to_remove.intersection_update(
            hookimpl.plugin for hookimpl in orig._hookimpls
        )
        # Optimization: if none of the plugins to remove actually implement the
        # hook, avoid the subset hook caller overhead.
        if not plugins_to_remove:
            return orig
        return _SubsetHookCaller(orig, plugins_to_remove)


def _formatdef(func: Callable[..., object]) -> str:
    return f"{func.__name__}{inspect.signature(func)}"
