#!/usr/bin/env python

from __future__ import (
    absolute_import,
    division,
    print_function,
    unicode_literals,
)

from .helpers import bad_module_attribute_use


class BadYAMLLoadUseLinter(bad_module_attribute_use.BadModuleAttributeUseLinter):
    """Single successor rule taking over the full DUO109 capability. The old
    code is retired as one unit rather than being split.
    """
    off_by_default = False

    _code = 'DUO2091'
    _error_tmpl = 'DUO2091 insecure use of "yaml" parsing function, prefer "safe_*" equivalent'

    @property
    def illegal_module_attributes(self):
        return {
            'yaml': [
                'dump',
                'dump_all',
                'load',
                'load_all',
            ],
        }
