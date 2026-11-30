#!/usr/bin/env python

from __future__ import (
    absolute_import,
    division,
    print_function,
    unicode_literals,
)

from ..helpers import bad_module_attribute_use


class BadPickleUnpicklerUseLinter(bad_module_attribute_use.BadModuleAttributeUseLinter):
    """Successor rule for the streaming-unreader slice of the retired DUO103
    capability. It only covers ``pickle.Unpickler`` / ``cPickle.Unpickler``.
    """
    off_by_default = False

    _code = 'DUO2033'
    _error_tmpl = 'DUO2033 insecure use of "pickle.Unpickler" / "cPickle.Unpickler"'

    @property
    def illegal_module_attributes(self):
        return {
            'cPickle': [
                'Unpickler',
            ],
            'pickle': [
                'Unpickler',
            ],
        }
