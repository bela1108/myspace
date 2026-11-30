#!/usr/bin/env python

from __future__ import (
    absolute_import,
    division,
    print_function,
    unicode_literals,
)

from ..helpers import bad_module_attribute_use


class BadPickleLoadsUseLinter(bad_module_attribute_use.BadModuleAttributeUseLinter):
    """Successor rule for the string/bytes-deserialization slice of the
    retired DUO103 capability. It only covers ``pickle.loads`` /
    ``cPickle.loads``.
    """
    off_by_default = False

    _code = 'DUO2032'
    _error_tmpl = 'DUO2032 insecure use of "pickle.loads" / "cPickle.loads"'

    @property
    def illegal_module_attributes(self):
        return {
            'cPickle': [
                'loads',
            ],
            'pickle': [
                'loads',
            ],
        }
