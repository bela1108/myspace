=============
Configuration
=============

.. currentmodule:: bottle

Bottle applications can store their configuration in :attr:`Bottle.config`, a dict-like object and central place for application specific settings. This dictionary controls many aspects of the framework, tells (newer) plugins what to do, and can be used to store your own configuration as well.

Configuration Basics
====================

The :attr:`Bottle.config` object behaves a lot like an ordinary dictionary. All the common dict methods work as expected. Let us start with some examples::

    import bottle
    app = bottle.default_app()             # or bottle.Bottle() if you prefer

    app.config['json.enable'] = False      # Turns off the automatic json serialization feature
    app.config['sqlite.db']   = ':memory:' # Tells the sqlite plugin which db to use
    app.config['myapp.param'] = 'value'    # Example for a custom config value.

    # Change many values at once
    app.config.update({
        'json.enable': False,
        'sqlite.db': ':memory:',
        'myapp.param': 'value'
    })

    # Add default values
    app.config.setdefault('myapp.param2', 'some default')

    # Receive values
    param  = app.config['myapp.param']
    param2 = app.config.get('myapp.param2', 'fallback value')

    # An example route using configuration values
    @app.route('/about', view='about.rst')
    def about():
        email = app.config.get('my.email', 'nomail@example.com')
        return {'email': email}

Helper functions can rely on :attr:`Request.app <BaseRequest.app>` to get the application
and configuration associated with the *current* request::

    from bottle import request
    def is_admin(user):
        return user == request.app.config['myapp.admin_user']

Naming Convention
=================

To make life easier, plugins and applications should follow some simple rules when it comes to config parameter names:

- All keys should be lowercase strings and follow the rules for python identifiers (no special characters but the underscore).
- Namespaces are separated by dots (e.g. ``namespace.field`` or ``namespace.subnamespace.field``).
- Bottle uses the root namespace for its own configuration. Plugins should store all their variables in their own namespace (e.g. ``sqlite.db`` or ``werkzeug.use_debugger``).
- Your own application should use a separate namespace (e.g. ``myapp.*``).


Load configuration from a File
=================================

.. versionadded 0.12

Configuration files are useful if you want to enable non-programmers to configure your application,
or just don't want to hack python module files just to change the database port. A very common syntax for configuration files is shown here:

.. code-block:: ini

    [sqlite]
    db = /tmp/test.db
    commit = auto
 
    [myapp]
    admin_user = defnull

With :meth:`ConfigDict.load_config` you can load these ``*.ini`` style configuration
files from disk and import their values into your existing configuration::

    app.config.load_config('/etc/myapp.conf')


Load configuration from a python module
==========================================

.. versionadded 0.13

Loading configuration from a Python module is a common pattern for Python
programs and frameworks. :meth:`ConfigDict.load_module` imports a python
module by name and adds all upper-case variables to configuration.

.. code-block:: python

     DEBUG = True
     SQLITE = {"db": ":memory:"}

.. code-block::

   >>> c = ConfigDict()
   >>> c.load_module('config')
   {'debug': True, 'sqlite.db': 'memory'}
   >>> c.load_module("config", squash=False)
   {'debug': True, 'sqlite': {'db': 'memory'}}

Configuration is flattened by default, similar to the behavior of :meth:`ConfigDict.load_dict`. You can prevent that by passing ``squash=False`` as a parameter.


Loading configuration from a :class:`dict`
==========================================

.. versionadded 0.12

Another useful method is :meth:`ConfigDict.load_dict`. This method takes
an entire structure of nested dictionaries and turns it into a flat list
of keys and values with namespaced keys::

    # Load an entire dict structure
    app.config.load_dict({
        'json.enable': False,
        'sqlite': { 'db': ':memory:' },
        'myapp': {
            'param': 'value',
            'param2': 'value2'
        }
    })
    
    assert app.config['myapp.param'] == 'value'

    # Load configuration from a json file
    with open('/etc/myapp.json') as fp:
        app.config.load_dict(json.load(fp))

.. _conf-hook:

Listening to configuration changes
==================================

.. versionadded 0.12

Bottle triggers the ``config`` application hook each time a value in :attr:`Bottle.config` is about to be changed.
This hook can be used to dynamically re-configure plugins or parts of your application once configuration changes at runtime.
For example:

  * Enable or disable maintenance or debug mode.
  * Reconnect to a new database.
  * Change the settings on a plugin or background service.
  * Resize worker thread pools.
  
The hook callback receives two arguments (key, new_value) and is called before the value is actually changed in the dictionary.
Raising an exception from this callback will prevent the change and preserve the old value.

::

  @app.hook('config')
  def on_config_change(key, value):
    if key == 'debug':
        switch_own_debug_mode_to(value)

The hook callbacks cannot *change* the value that is to be stored to the dictionary. That is what filters are for.


.. _maintenance-mode:

Maintenance mode
================

Applications can enter maintenance mode without replacing their routes. Turn
maintenance on and declare which routes remain available through an explicit
scope::

    app.maintenance = True
    app.maintenance_scope = ['/health', '/status', '/read/']

Scope entries may be route names, route rules, path prefixes, glob patterns,
compiled regular expressions or predicates. Mount prefixes work as path
prefixes, and a child application may enter maintenance independently of the
application that mounts it. A child that is in maintenance blocks protected
routes even while its parent is still serving normally, and the parent's
scope must also allow a route before it reaches the child.

Individual routes can opt in or out of the scope declaratively::

    @app.route('/health', maintenance=True)
    def health():
        return 'ok'

    @app.route('/admin', maintenance=False)
    def admin():
        ...

Protected requests receive a regular ``503 Service Unavailable`` HTTP error,
so app-specific ``@app.error(503)`` handlers and error pages are used. The
default reason is the same for direct, mounted and unmatched routes.

Use :attr:`Bottle.maintenance_status` for an in-process status query::

    status = app.maintenance_status('/health')
    if status.blocked:
        ...

The returned mapping is truthy while maintenance is active and exposes
``blocked``, ``allowed``, ``status_code``, ``reason``, ``message`` and
``scope``. ``app.is_maintenance()`` and ``app.is_maintenance_blocked()`` are
shortcuts. Leaving maintenance mode is simply::

    app.maintenance = False

Without an explicit scope, every route is protected. ``app.maintenance =
'readonly'`` additionally limits requests to ``GET``, ``HEAD`` and
``OPTIONS``. Use ``maintenance_methods``, ``maintenance_message``,
``maintenance_retry_after`` or a configuration dictionary for finer control::

    app.maintenance = {
        'scope': ['/health'],
        'message': 'Archive is being updated.',
        'retry_after': 120,
    }

Existing applications need no changes: maintenance is disabled by default.


.. _conf-meta:

Filters and other Meta Data
===========================

.. versionadded 0.12

:class:`ConfigDict` allows you to store meta data along with configuration keys. Two meta fields are currently defined:

``help``
    A help or description string. May be used by debugging, introspection or
    admin tools to help the site maintainer configuring their application.
``filter``
    A callable that accepts and returns a single value. If a filter is defined for a key, any new value stored to that key is first passed through the filter callback. The filter can be used to cast the value to a different type, check for invalid values (throw a ValueError) or trigger side effects.

This feature is most useful for plugins. They can validate their config parameters or trigger side effects using filters and document their configuration via ``help`` fields::

    class SomePlugin(object):
        def setup(app):
            app.config.meta_set('some.int', 'filter', int)
            app.config.meta_set('some.list', 'filter',
                lambda val: str(val).split(';'))
            app.config.meta_set('some.list', 'help',
                'A semicolon separated list.')

        def apply(self, callback, route):
            ...

    import bottle
    app = bottle.default_app()
    app.install(SomePlugin())

    app.config['some.list'] = 'a;b;c'     # Actually stores ['a', 'b', 'c']
    app.config['some.int'] = 'not an int' # raises ValueError


API Documentation
=================

.. versionadded 0.12

.. autoclass:: ConfigDict
   :members:
   :no-index:
