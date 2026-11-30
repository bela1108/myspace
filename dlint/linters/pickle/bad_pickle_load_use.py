#!/usr/bin/env python

from __future__ import (
    absolute_import,
    division,
    print_function,
    unicode_literals,
)

from ..helpers import bad_module_attribute_use


class BadPickleLoadUseLinter(bad_module_attribute_use.BadModuleAttributeUseLinter):
    """Successor rule for the stream-reading slice of the retired DUO103
    capability. It only covers ``pickle.load`` / ``cPickle.load``; the
    ``loads`` and ``Unpickler`` slices are owned by separate rules.
    """
    off_by_default = False

    _code = 'DUO2031'
    _error_tmpl = 'DUO2031 insecure use of "pickle.load" / "cPickle.load"'

    @property
    def illegal_module_attributes(self):
        return {
            'cPickle': [
                'load',
            ],
            'pickle': [
                'load',
            ],
        }
