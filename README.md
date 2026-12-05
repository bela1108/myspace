PyYAML
======

A full-featured YAML processing framework for Python

## Installation

To install, type `python setup.py install`.

By default, the `setup.py` script checks whether LibYAML is installed and if
so, builds and installs LibYAML bindings.
To skip the check and force installation of LibYAML bindings, use the option
`--with-libyaml`: `python setup.py --with-libyaml install`.
To disable the check and skip building and installing LibYAML bindings, use
`--without-libyaml`: `python setup.py --without-libyaml install`.

When LibYAML bindings are installed, you may use fast LibYAML-based parser and
emitter as follows:

    >>> yaml.load(stream, Loader=yaml.CLoader)
    >>> yaml.dump(data, Dumper=yaml.CDumper)

If you don't trust the input YAML stream, you should use:

    >>> yaml.safe_load(stream)

## Anchor-aware public projections

The optional ``yaml.anchor_guard`` module implements an explainable projection
between PyYAML composition and business objects.  It tracks anchor scope, alias
consumption, merge candidates and overrides, and multi-document source identity.
The default public policy keeps approved purpose/text fields while omitting
member-bearing fields such as ``members``, ``member_ids`` and ``reviewers``.

    >>> result = yaml.project_yaml(stream, source_id="network-groups.yaml")
    >>> result.to_yaml()
    >>> result.public_report_json()

The report contains sanitized decisions and inheritance steps without member
values.  ``result.dump_archive()`` exports a stable scope manifest that can be
reloaded with ``ProjectionResult.load_archive``; the public YAML output remains
safe after repeated dump/load/projection cycles.  The command-line entry point
is ``python -m yaml.anchor_guard config.yaml --report``.  The executable
contract is covered by ``tests/test_anchor_guard.py``.

## Testing

PyYAML includes a comprehensive test suite.

To run the complete local test suite, type:

    make test

This creates a local Python environment, runs the pure Python tests, builds a
local copy of LibYAML, and then runs the LibYAML extension tests. The local
LibYAML build is pinned by `LIBYAML-REF`, which defaults to `0.2.5`.

To run only one test mode:

    make test-python
    make test-libyaml

To test with a specific Python version:

    make test PYTHON-VERSION=3.13.5

## Further Information

* For more information, check the
  [PyYAML homepage](https://github.com/yaml/pyyaml).

* [PyYAML tutorial and reference](http://pyyaml.org/wiki/PyYAMLDocumentation).

* Discuss PyYAML with the maintainers on
  Matrix at https://matrix.to/#/#pyyaml:yaml.io or
  IRC #pyyaml irc.libera.chat

* Submit bug reports and feature requests to the
  [PyYAML bug tracker](https://github.com/yaml/pyyaml/issues).

## License

The PyYAML module was written by Kirill Simonov <xi@resolvent.net>.
It is currently maintained by the YAML and Python communities.

PyYAML is released under the MIT license.

See the file LICENSE for more details.
