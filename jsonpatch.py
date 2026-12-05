# python-json-patch - An implementation of the JSON Patch format
# https://github.com/stefankoegl/python-json-patch
#
# Copyright (c) 2011 Stefan Kögl <stefan@skoegl.net>
#
# Redistribution and use in source and binary forms, with or without
# modification, are permitted provided that the following conditions are met:
#
# 1. Redistributions of source code must retain the above copyright notice,
#    this list of conditions and the following disclaimer.
#
# 2. Redistributions in binary form must reproduce the above copyright notice,
#    this list of conditions and the following disclaimer in the documentation
#    and/or other materials provided with the distribution.
#
# 3. Neither the name of the copyright holder nor the names of its
#    contributors may be used to endorse or promote products derived from this
#    software without specific prior written permission.
#
# THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
# AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
# IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
# ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE
# LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
# CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
# SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
# INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
# CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
# ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
# POSSIBILITY OF SUCH DAMAGE.
#

""" Apply JSON-Patches (RFC 6902) """

import bisect
import collections
import copy
from dataclasses import dataclass
from enum import Enum
import functools
import json
from collections.abc import (Mapping, MutableMapping, MutableSequence,
                             Sequence)
from difflib import SequenceMatcher
from itertools import combinations
from types import MappingProxyType

from jsonpointer import JsonPointer, JsonPointerException


_ST_ADD = 0
_ST_REMOVE = 1

# Up to which product of their lengths DiffBuilder matches up all equal items
# of two lists
_EXACT_MATCH_LIMIT = 500 ** 2


# The from_parts of pointer classes that don't override it, see path_join
_JSONPOINTER_FROM_PARTS = JsonPointer.from_parts.__func__


# Will be parsed by setup.py to determine package metadata
__author__ = 'Stefan Kögl <stefan@skoegl.net>'
__version__ = '1.48'
__website__ = 'https://github.com/stefankoegl/python-json-patch'
__license__ = 'BSD-3-Clause'


class JsonPatchException(Exception):
    """Base Json Patch exception"""

    def __init__(self, *args, **kwargs):
        """Initialize a new instance of a JsonPatchException

        :param op: The operation that failed. It is attached to the exception
                   so that callers can inspect (or modify) the failing patch
                   operation. This is either a :class:`PatchOperation`
                   instance or, if the operation could not be constructed,
                   the raw operation object.
        :type op: PatchOperation or dict or None
        """
        self.op = kwargs.pop('op', None)
        super().__init__(*args, **kwargs)


class InvalidJsonPatch(JsonPatchException):
    """ Raised if an invalid JSON Patch is created """


class JsonPatchConflict(JsonPatchException):
    """Raised if patch could not be applied due to conflict situation such as:
    - attempt to add object key when it already exists;
    - attempt to operate with nonexistence object key;
    - attempt to insert value to array at position beyond its size;
    - etc.
    """


class JsonPatchPathNotFound(JsonPatchConflict):
    """Raised if the location an operation has to act on does not exist.

    This is the case for

    - a ``remove`` or ``replace`` whose ``path`` refers to a non-existent
      object member or array element, and
    - a ``move`` or ``copy`` whose ``from`` refers to a non-existent object
      member or array element.

    It is a subclass of :class:`JsonPatchConflict`, so existing code that
    catches :class:`JsonPatchConflict` continues to work. It can be caught on
    its own to tell a missing location apart from other conflicts, for
    example to implement a ``remove`` that ignores members which are already
    absent (see the tutorial).
    """


class JsonPatchTestFailed(JsonPatchException, AssertionError):
    """ A Test operation failed """


def multidict(ordered_pairs):
    """Convert duplicate keys values to lists."""
    # read all values into lists
    mdict = collections.defaultdict(list)
    for key, value in ordered_pairs:
        mdict[key].append(value)

    return dict(
        # unpack lists that have only 1 item
        (key, values[0] if len(values) == 1 else values)
        for key, values in mdict.items()
    )


# The "object_pairs_hook" parameter is used to handle duplicate keys when
# loading a JSON object.
_jsonloads = functools.partial(json.loads, object_pairs_hook=multidict)


def apply_patch(doc, patch, in_place=False, pointer_cls=JsonPointer,
                atomic=False):
    """Apply patch operations to the specified JSON document.

    :param doc: JSON document, including arrays and scalar values.
    :type doc: object

    :param patch: Iterable of operation dicts or a raw JSON-encoded string.
    :type patch: iterable or str

    :param in_place: While ``True`` patch will modify target document.
                     By default patch will be applied to document copy.
    :type in_place: bool

    :param pointer_cls: JSON pointer class to use.
    :type pointer_cls: Type[JsonPointer]

    :param atomic: With ``in_place=True``, undo the changes of all preceding
                   operations if an operation fails, so that ``doc`` is
                   either fully patched or left unchanged. See
                   :meth:`JsonPatch.apply`.
    :type atomic: bool

    :return: Resulting document, which may have a different type from ``doc``.
    :rtype: object

    >>> doc = {'foo': 'bar'}
    >>> patch = [{'op': 'add', 'path': '/baz', 'value': 'qux'}]
    >>> other = apply_patch(doc, patch)
    >>> doc is not other
    True
    >>> other == {'foo': 'bar', 'baz': 'qux'}
    True
    >>> patch = [{'op': 'add', 'path': '/baz', 'value': 'qux'}]
    >>> apply_patch(doc, patch, in_place=True) == {'foo': 'bar', 'baz': 'qux'}
    True
    >>> doc == other
    True
    """

    if isinstance(patch, (str, bytes)):
        patch = JsonPatch.from_string(patch, pointer_cls=pointer_cls)
    else:
        patch = JsonPatch(patch, pointer_cls=pointer_cls)
    return patch.apply(doc, in_place, atomic=atomic)


def make_patch(src, dst, pointer_cls=JsonPointer, generate_test_ops=False):
    """Generates patch by comparing two document objects. Actually is
    a proxy to :meth:`JsonPatch.from_diff` method. The resulting patch
    transforms `src` into `dst`, so it has to be applied to `src` (or to a
    document equal to it).

    :param src: Source JSON document, including arrays and scalar values.
    :type src: object

    :param dst: Target JSON document, including arrays and scalar values.
    :type dst: object

    :param pointer_cls: JSON pointer class to use. The paths of the
                        created operations are written with
                        :func:`path_join`, so they use its syntax.
    :type pointer_cls: Type[JsonPointer]

    :param generate_test_ops: Precede each ``remove`` and ``replace``
                              operation by a ``test`` operation that checks
                              the value it removes or replaces, so the patch
                              fails on documents that differ from `src` there.
    :type generate_test_ops: bool

    :raises TypeError: if the documents differ in an object member whose
                       name is not a string, see :meth:`JsonPatch.from_diff`.

    >>> src = {'foo': 'bar', 'numbers': [1, 3, 4, 8]}
    >>> dst = {'baz': 'qux', 'numbers': [1, 4, 7]}
    >>> patch = make_patch(src, dst)
    >>> new = patch.apply(src)
    >>> new == dst
    True
    """

    return JsonPatch.from_diff(src, dst, pointer_cls=pointer_cls,
                               generate_test_ops=generate_test_ops)


def path_split(path, pointer_cls=JsonPointer):
    """Splits the ``path`` (or ``from``) of an operation into its parts.

    The parts are the unescaped reference tokens of the JSON Pointer: ``~1``
    becomes ``/`` and ``~0`` becomes ``~``. They are always strings, also
    those that refer to array elements, as only the document a path is
    applied to tells whether a part is an object key or an array index.

    This is the reverse of :func:`path_join`.

    :param path: The path, a JSON Pointer such as ``'/foo/0'``.
    :type path: str

    :param pointer_cls: JSON pointer class to parse the path with.
    :type pointer_cls: Type[JsonPointer]

    :return: The unescaped parts of the path; empty for the whole document
             (the path ``''``).
    :rtype: tuple[str, ...]

    :raises JsonPointerException: if ``path`` is not a valid JSON Pointer.

    >>> path_split('/foo/0')
    ('foo', '0')
    >>> path_split('/~1fields~1test/a~0b')
    ('/fields/test', 'a~b')
    >>> path_split('')
    ()
    """
    return tuple(pointer_cls(path).parts)


def path_join(parts, pointer_cls=JsonPointer):
    """Joins unescaped parts into a path, as used in the ``path`` (or
    ``from``) of an operation.

    Each part is converted to a string and escaped: ``~`` becomes ``~0`` and
    ``/`` becomes ``~1``. Integers can be used for array indices.

    This is the reverse of :func:`path_split`. :meth:`JsonPatch.from_diff`
    and :func:`make_patch` use it to write the paths of the operations they
    create, so these use the syntax of their ``pointer_cls``.

    If ``pointer_cls`` overrides ``JsonPointer.from_parts``,
    the path is ``pointer_cls.from_parts(parts).path``, so a pointer class
    with a different path syntax overrides ``from_parts`` to build pointers
    from parts. Otherwise the path is a JSON Pointer as defined by RFC 6901,
    and ``pointer_cls`` is not used, as ``from_parts`` of ``JsonPointer``
    always builds such a pointer.

    :param parts: The object keys and array indices that lead to the
                  location; empty for the whole document.
    :type parts: Iterable[str | int]

    :param pointer_cls: JSON pointer class to build the path with.
    :type pointer_cls: Type[JsonPointer]

    :return: The path, a JSON Pointer.
    :rtype: str

    >>> path_join(['foo', 0])
    '/foo/0'
    >>> path_join(['/fields/test', 'a~b'])
    '/~1fields~1test/a~0b'
    >>> path_join([])
    ''
    """
    from_parts = getattr(pointer_cls, 'from_parts', None)
    if from_parts is None or \
            getattr(from_parts, '__func__', None) is _JSONPOINTER_FROM_PARTS:
        # Also for subclasses that only change how paths are parsed, which
        # JsonPointer.from_parts would parse an RFC 6901 pointer with
        return _to_pointer(parts)

    return from_parts(parts).path


class _NullJournal:
    """Performs the changes of patch operations without recording them."""

    @staticmethod
    def setitem(container, key, value):
        container[key] = value

    @staticmethod
    def delitem(container, key):
        del container[key]

    @staticmethod
    def insert(container, index, value):
        container.insert(index, value)

    @staticmethod
    def append(container, value):
        container.append(value)


_NO_JOURNAL = _NullJournal()


class _Journal:
    """Performs the changes of patch operations and records how to undo them.

    Each undo step refers to the changed container itself rather than to a
    path. As :meth:`rollback` undoes the steps in reverse order, every
    container is in the same state as right after its change when the step is
    undone, so list indices still refer to the same items. Removed and
    replaced values are kept as they are; they are detached from the
    document, so restoring them needs no copy.

    Restoring a removed member adds it at the end of its mapping, so the
    order of the members of each dict that loses one is recorded once, and
    restored after all steps have been undone. This is limited to dicts
    (including subclasses such as OrderedDict or Counter), whose order is the
    order of insertion; moving a member of other mappings, such as a
    ChainMap, to the end can add it to a different underlying mapping.
    """

    def __init__(self):
        self._undo = []
        # id of a mapping -> (mapping, its keys before the first removal)
        self._orders = {}

    def setitem(self, container, key, value):
        if (isinstance(container, MutableMapping) and key not in container or
                # a ChainMap adds the members of its other mappings that are
                # set to its first one
                isinstance(container, collections.ChainMap) and
                key not in container.maps[0]):
            container[key] = value
            self._undo.append((_undo_delitem, container, key))
        else:
            old = container[key]
            container[key] = value
            self._undo.append((_undo_setitem, container, key, old))

    def delitem(self, container, key):
        # reading a missing member can create it, e.g. in a defaultdict
        if isinstance(container, Mapping) and key not in container:
            raise KeyError(key)
        old = container[key]
        if isinstance(container, MutableSequence):
            del container[key]
            self._undo.append((_undo_insert, container, key, old))
        elif isinstance(container, MutableMapping):
            if (isinstance(container, dict) and
                    id(container) not in self._orders):
                self._orders[id(container)] = (container, list(container))
            del container[key]
            self._undo.append((_undo_setitem, container, key, old))
        else:
            del container[key]
            self._undo.append((_undo_setitem, container, key, old))

    def insert(self, container, index, value):
        container.insert(index, value)
        self._undo.append((_undo_delitem, container, index))

    def append(self, container, value):
        if (isinstance(container, collections.deque) and
                container.maxlen is not None and
                len(container) == container.maxlen):
            # A full bounded deque drops its first item to make room
            if container.maxlen:
                dropped = container[0]
                container.append(value)
                self._undo.append((_undo_dropping_append, container, dropped))
            else:
                container.append(value)  # it stays empty
            return
        container.append(value)
        # the list may shrink again before this step is undone, but by then
        # it has the same length as right after the append
        self._undo.append((_undo_delitem, container, len(container) - 1))

    def rollback(self):
        """Undoes all recorded changes, the most recent one first."""
        while self._undo:
            step = self._undo.pop()
            step[0](*step[1:])
        for mapping, keys in self._orders.values():
            _reorder(mapping, keys)
        self._orders.clear()


def _undo_setitem(container, key, value):
    container[key] = value


def _undo_delitem(container, key):
    del container[key]


def _undo_insert(container, index, value):
    container.insert(index, value)


def _undo_dropping_append(deque, dropped):
    del deque[-1]
    deque.appendleft(dropped)


def _reorder(mapping, keys):
    """Restores the order of the members of a mapping after a rollback.

    ``keys`` are its keys before its first removal. They can include
    members that the patch added before, and that the rollback has removed
    again; the original members appear in it in their original order.
    """
    keys = [key for key in keys if key in mapping]
    start = next((index for index, (key, original)
                  in enumerate(zip(mapping, keys)) if key != original),
                 len(keys))
    # Move the members from the first misplaced one on to the end. Unlike
    # update(), which e.g. a Counter uses to add counts, this only uses the
    # operations the rollback itself uses
    for key in keys[start:]:
        mapping[key] = mapping.pop(key)


def _plain_operation(operation, pointer_cls):
    """Returns operation as a dict whose 'path' and 'from' are strings.

    Both can be given as pointer objects instead. These are replaced by
    their paths, so that the operation is JSON-serializable, and can be
    compared to one that was given the paths. This is done in a copy; an
    operation that is a dict already and has no pointer objects is returned
    as it is.
    """
    paths = {member: operation[member].path for member in ('path', 'from')
             if member in operation and
             isinstance(operation[member], pointer_cls)}
    if paths:
        return dict(operation, **paths)
    return operation if isinstance(operation, dict) else dict(operation)


class PatchOperation:
    """A single operation inside a JSON Patch."""

    def __init__(self, operation, pointer_cls=JsonPointer):
        self.pointer_cls = pointer_cls

        if not operation.__contains__('path'):
            raise InvalidJsonPatch("Operation must have a 'path' member", op=operation)

        if isinstance(operation['path'], self.pointer_cls):
            self.location = operation['path'].path
            self.pointer = operation['path']
        else:
            self.location = operation['path']
            try:
                self.pointer = self.pointer_cls(self.location)
            except TypeError:
                raise InvalidJsonPatch("Invalid 'path'", op=operation)

        # Setters update operation members, even when the input is read-only.
        self.operation = operation if isinstance(operation, dict) else dict(operation)

    def _from_pointer(self):
        """Builds the pointer of the 'from' member like __init__ builds the
        one of 'path'."""
        try:
            from_ptr = self.operation['from']
        except KeyError:
            raise InvalidJsonPatch(
                "The operation does not contain a 'from' member", op=self)

        if isinstance(from_ptr, self.pointer_cls):
            return from_ptr

        try:
            return self.pointer_cls(from_ptr)
        except TypeError:
            raise InvalidJsonPatch("Invalid 'from'", op=self)

    def apply(self, obj):
        """Applies the patch operation to the specified object."""
        return self._apply(obj, _NO_JOURNAL)

    def _apply(self, obj, journal):
        """Applies the operation, making all changes through ``journal``, so
        that :meth:`JsonPatch.apply` can undo them with ``atomic=True``.

        Subclasses either implement this method or override :meth:`apply`.
        """
        raise NotImplementedError('should implement the patch operation.')

    def __hash__(self):
        # Other members can hold arrays or objects, which are unhashable.
        # Operations that compare equal still have equal 'op' and 'path'.
        operation = _plain_operation(self.operation, self.pointer_cls)
        return hash((operation.get('op'), operation['path']))

    def __eq__(self, other):
        if not isinstance(other, PatchOperation):
            return False
        # e.g. tests for 1 and for true behave differently
        # and paths are equal to pointer objects for them
        return _json_equal(
            _plain_operation(self.operation, self.pointer_cls),
            _plain_operation(other.operation, other.pointer_cls))

    @property
    def path(self):
        """The location of the object or array that contains the target of
        the operation, i.e. its ``path`` without the last part, written in
        the syntax of ``pointer_cls`` (see :func:`path_join`).

        For example ``'/a/0'`` for the ``path`` ``'/a/0/b'``, and ``''`` for
        a target at the top level of the document. The last part is
        :attr:`key`.
        """
        return path_join(self.pointer.parts[:-1], self.pointer_cls)

    @property
    def key(self):
        """The last part of ``path``, as returned by :meth:`get_part`.
        Setting it changes the ``path`` member of the operation."""
        return self.get_part(-1)

    @key.setter
    def key(self, value):
        self.set_part(-1, value)

    def get_part(self, index):
        """Returns the part of ``path`` at ``index``, unescaped.

        The part is converted to an int if ``int()`` accepts it, and is a
        str otherwise. Whether it is an array index or an object key is not
        checked, as only the document tells, so numeric object keys are
        converted as well: ``'01'`` and ``'1_0'`` become ``1`` and ``10``.
        To get the exact keys, use :func:`path_split` or ``pointer.parts``.

        >>> op = RemoveOperation({'op': 'remove', 'path': '/a/0/01/b'})
        >>> [op.get_part(i) for i in range(4)]
        ['a', 0, 1, 'b']
        >>> path_split(op.location)
        ('a', '0', '01', 'b')
        """
        try:
            return int(self.pointer.parts[index])
        except ValueError:
            return self.pointer.parts[index]

    def set_part(self, index, value):
        self.pointer.parts[index] = str(value)
        self.location = self.pointer.path
        self.operation['path'] = self.location


class RemoveOperation(PatchOperation):
    """Removes an object property or an array element."""

    def _apply(self, obj, journal):
        subobj, part = self.pointer.to_last(obj)

        if part is None:
            raise JsonPatchConflict("can't remove the whole document", op=self)

        if isinstance(subobj, Sequence) and not isinstance(part, int):
            raise JsonPointerException("invalid array index '{0}'".format(part))

        try:
            journal.delitem(subobj, part)
        except (KeyError, IndexError):
            msg = "can't remove a non-existent object '{0}'".format(part)
            raise JsonPatchPathNotFound(msg, op=self)
        except TypeError as ex:
            raise JsonPatchConflict(str(ex), op=self)

        return obj


class AddOperation(PatchOperation):
    """Adds an object property or an array element."""

    def _apply(self, obj, journal):
        try:
            value = self.operation["value"]
        except KeyError:
            raise InvalidJsonPatch(
                "The operation does not contain a 'value' member", op=self)

        # Insert a copy so the document does not share mutable values with
        # the patch; otherwise later operations would modify the patch itself.
        value = copy.deepcopy(value)
        if journal is _NO_JOURNAL:
            # subclasses may override _add without the journal parameter
            return self._add(obj, value)
        return self._add(obj, value, journal)

    def _add(self, obj, value, journal=_NO_JOURNAL):
        subobj, part = self.pointer.to_last(obj)

        if part is None:
            return value  # we're replacing the root, whatever its type

        if isinstance(subobj, MutableSequence):
            if part == '-':
                journal.append(subobj, value)

            elif part > len(subobj) or part < 0:
                raise JsonPatchConflict("can't insert outside of list", op=self)

            else:
                journal.insert(subobj, part, value)

        elif isinstance(subobj, MutableMapping):
            journal.setitem(subobj, part, value)

        else:
            raise JsonPatchConflict("unable to fully resolve json pointer {0}, part {1}".format(self.location, part), op=self)
        return obj


class ReplaceOperation(PatchOperation):
    """Replaces an object property or an array element by a new value."""

    def _apply(self, obj, journal):
        try:
            value = self.operation["value"]
        except KeyError:
            raise InvalidJsonPatch(
                "The operation does not contain a 'value' member", op=self)

        # copied for the same reason as in AddOperation._apply
        value = copy.deepcopy(value)

        subobj, part = self.pointer.to_last(obj)

        if part is None:
            return value

        if isinstance(subobj, MutableSequence):
            # '-' only refers to the (nonexistent) element after the end of
            # an array; for an object it is an ordinary member name
            if part == "-":
                raise InvalidJsonPatch("'path' with '-' can't be applied to 'replace' operation", op=self)

            if part >= len(subobj) or part < 0:
                raise JsonPatchPathNotFound("can't replace outside of list", op=self)

        elif isinstance(subobj, MutableMapping):
            if part not in subobj:
                msg = "can't replace a non-existent object '{0}'".format(part)
                raise JsonPatchPathNotFound(msg, op=self)
        else:
            raise JsonPatchConflict("unable to fully resolve json pointer {0}, part {1}".format(self.location, part), op=self)

        journal.setitem(subobj, part, value)
        return obj


class MoveOperation(PatchOperation):
    """Moves an object property or an array element to a new location."""

    def _apply(self, obj, journal):
        from_ptr = self._from_pointer()

        # Checked before anything is resolved, as removing an array element
        # shifts its siblings, so the target would resolve to a different
        # location. This also covers moving the whole document ('from' is "").
        if self.pointer != from_ptr and self.pointer.contains(from_ptr):
            raise JsonPatchConflict('Cannot move values into their own children', op=self)

        subobj, part = _to_existing_last(from_ptr, obj)

        # Moving the whole document onto itself is a no-op
        if part is None:
            return obj

        try:
            value = subobj[part]
        except (KeyError, IndexError) as ex:
            raise JsonPatchPathNotFound(str(ex), op=self)

        # If source and target are equal, this is a no-op
        if self.pointer == from_ptr:
            return obj

        try:
            obj = RemoveOperation({
                'op': 'remove',
                'path': self.operation['from']
            }, pointer_cls=self.pointer_cls)._apply(obj, journal)

            # the value has been detached from its old location, so no copy
            # needed
            obj = AddOperation({
                'op': 'add',
                'path': self.location,
            }, pointer_cls=self.pointer_cls)._add(obj, value, journal)
        except JsonPatchException as ex:
            # report the failure against this operation rather than the
            # internal, synthetic remove / add operations
            ex.op = self
            raise

        return obj

    @property
    def from_path(self):
        """Like :attr:`PatchOperation.path`, but of the ``from`` member: the location of
        the object or array that contains the moved value."""
        from_ptr = self._from_pointer()
        return path_join(from_ptr.parts[:-1], self.pointer_cls)

    @property
    def from_key(self):
        """The last part of ``from``, as returned by
        :meth:`get_from_part`. Setting it changes the ``from`` member of the
        operation."""
        return self.get_from_part(-1)

    @from_key.setter
    def from_key(self, value):
        self.set_from_part(-1, value)

    def get_from_part(self, index):
        """Like :meth:`PatchOperation.get_part`, but returns the part of
        ``from`` at ``index``: also numeric object keys become ints."""
        from_ptr = self._from_pointer()
        try:
            return int(from_ptr.parts[index])
        except ValueError:
            return from_ptr.parts[index]

    def set_from_part(self, index, value):
        from_ptr = self._from_pointer()
        from_ptr.parts[index] = str(value)
        self.operation['from'] = from_ptr.path


class TestOperation(PatchOperation):
    """Test value by specified location."""

    def _apply(self, obj, journal):
        try:
            subobj, part = self.pointer.to_last(obj)
            if part is None:
                val = subobj
            else:
                val = self.pointer.walk(subobj, part)
        except JsonPointerException as ex:
            raise JsonPatchTestFailed(str(ex), op=self)

        try:
            value = self.operation['value']
        except KeyError:
            raise InvalidJsonPatch(
                "The operation does not contain a 'value' member", op=self)

        if not _json_equal(val, value):
            msg = '{0} ({1}) is not equal to tested value {2} ({3})'
            raise JsonPatchTestFailed(msg.format(val, type(val),
                                                 value, type(value)), op=self)

        return obj


class CopyOperation(PatchOperation):
    """ Copies an object property or an array element to a new location """

    def _apply(self, obj, journal):
        from_ptr = self._from_pointer()

        subobj, part = _to_existing_last(from_ptr, obj)
        try:
            value = copy.deepcopy(subobj if part is None else subobj[part])
        except (KeyError, IndexError) as ex:
            raise JsonPatchPathNotFound(str(ex), op=self)

        # value is already a deep copy, no need to copy it again
        try:
            obj = AddOperation({
                'op': 'add',
                'path': self.location,
            }, pointer_cls=self.pointer_cls)._add(obj, value, journal)
        except JsonPatchException as ex:
            # report the failure against this operation rather than the
            # internal, synthetic add operation
            ex.op = self
            raise

        return obj


class AppendOperation(PatchOperation):
    """Appends a string suffix to an existing string (not part of RFC 6902)."""

    def _apply(self, obj, journal):
        try:
            value = self.operation['value']
        except KeyError:
            raise InvalidJsonPatch("The operation does not contain a 'value' member", op=self)
        if not isinstance(value, str):
            raise JsonPatchConflict("Cannot append a non-string value", op=self)

        try:
            subobj, part = self.pointer.to_last(obj)
        except JsonPointerException as ex:
            raise JsonPatchPathNotFound(str(ex), op=self)

        if part is None:
            raise JsonPatchConflict("Cannot append to root document", op=self)
        if isinstance(subobj, MutableSequence):
            if not isinstance(part, int) or part < 0 or part >= len(subobj):
                raise JsonPatchPathNotFound("Cannot append outside of list", op=self)
        elif isinstance(subobj, MutableMapping):
            if part not in subobj:
                raise JsonPatchPathNotFound("Cannot append to a non-existent member", op=self)
        else:
            raise JsonPatchConflict("Cannot append to a non-string value", op=self)

        if not isinstance(subobj[part], str):
            raise JsonPatchConflict("Cannot append to a non-string value", op=self)
        journal.setitem(subobj, part, subobj[part] + value)
        return obj


def _restore(obj, saved):
    """Restores the contents of a document from a copy of it.

    Only the items of mappings and sequences are restored, not other state
    that a custom operation can change, such as attributes or the list of
    mappings of a ChainMap.
    """
    if isinstance(obj, collections.ChainMap):
        # restore each mapping, so that none takes over another's members
        for mapping, saved_mapping in zip(obj.maps, saved.maps):
            _restore(mapping, saved_mapping)
    elif isinstance(obj, MutableMapping):
        obj.clear()
        obj.update(saved)
    elif isinstance(obj, MutableSequence):
        # not obj[:] = saved, as e.g. deque doesn't support slices
        obj.clear()
        obj.extend(saved)
    # Immutable containers can't have changed, but their children can
    elif isinstance(obj, Mapping):
        for key in saved:
            _restore(obj[key], saved[key])
    elif isinstance(obj, Sequence) and not isinstance(obj, (str, bytes)):
        for item, saved_item in zip(obj, saved):
            _restore(item, saved_item)


_JOURNALED_OPERATIONS = (
    RemoveOperation, AddOperation, ReplaceOperation, MoveOperation,
    TestOperation, CopyOperation,
)


def _supports_journal(operation):
    """Whether all changes of ``operation`` go through its journal, which is
    the case for the built-in operations unless a subclass, or the operation
    object itself, changes how they are applied."""
    overridden = getattr(operation, '__dict__', {})
    if any(name in overridden for name in ('apply', '_apply', '_add')):
        return False
    cls = type(operation)
    if getattr(cls, 'apply', None) is not PatchOperation.apply:
        return False
    if not any(getattr(cls, '_apply', None) is base._apply
               for base in _JOURNALED_OPERATIONS):
        return False
    if isinstance(operation, AddOperation) and cls._add is not AddOperation._add:
        return False
    return True


class JsonPatch:
    """A JSON Patch is an iterable of Patch Operations.

    Accepts sequences, iterators, generators, and other iterables of operation
    dictionaries. Non-sequence inputs are materialized before validation so
    the resulting patch can be applied repeatedly.

    >>> patch = JsonPatch([
    ...     {'op': 'add', 'path': '/foo', 'value': 'bar'},
    ...     {'op': 'add', 'path': '/baz', 'value': [1, 2, 3]},
    ...     {'op': 'remove', 'path': '/baz/1'},
    ...     {'op': 'test', 'path': '/baz', 'value': [1, 3]},
    ...     {'op': 'replace', 'path': '/baz/0', 'value': 42},
    ...     {'op': 'remove', 'path': '/baz/1'},
    ... ])
    >>> doc = {}
    >>> result = patch.apply(doc)
    >>> expected = {'foo': 'bar', 'baz': [42]}
    >>> result == expected
    True

    JsonPatch object is iterable, so you can easily access each patch
    statement in a loop:

    >>> lpatch = list(patch)
    >>> expected = {'op': 'add', 'path': '/foo', 'value': 'bar'}
    >>> lpatch[0] == expected
    True
    >>> lpatch == patch.patch
    True

    Also JsonPatch could be converted directly to :class:`bool` if it contains
    any operation statements:

    >>> bool(patch)
    True
    >>> bool(JsonPatch([]))
    False

    This behavior is very handy with :func:`make_patch` to write more readable
    code:

    >>> old = {'foo': 'bar', 'numbers': [1, 3, 4, 8]}
    >>> new = {'baz': 'qux', 'numbers': [1, 4, 7]}
    >>> patch = make_patch(old, new)
    >>> if patch:
    ...     # document have changed, do something useful
    ...     patch.apply(old)    #doctest: +ELLIPSIS
    {...}
    """
    json_dumper = staticmethod(json.dumps)
    json_loader = staticmethod(_jsonloads)

    operations = MappingProxyType({
        'remove': RemoveOperation,
        'add': AddOperation,
        'replace': ReplaceOperation,
        'move': MoveOperation,
        'test': TestOperation,
        'copy': CopyOperation,
    })

    def __init__(self, patch, pointer_cls=JsonPointer):
        self.pointer_cls = pointer_cls

        if isinstance(patch, (str, bytes, Mapping)):
            raise InvalidJsonPatch("Document is expected to be sequence of operations")
        try:
            self.patch = list(patch)
        except TypeError:
            raise InvalidJsonPatch("Document is expected to be sequence of operations")

        # Verify that the structure of the patch document
        # is correct by retrieving each patch element.
        # Much of the validation is done in the initializer
        # though some is delayed until the patch is applied.
        for index, op in enumerate(self.patch):
            # We're only checking for strings in the following check
            # for two reasons:
            #
            # - It should come from JSON, which only allows strings as
            #   dictionary keys, so having a string here unambiguously means
            #   someone used: {"op": ..., ...} instead of [{"op": ..., ...}].
            #
            # - There's no possible false positive: if someone give a sequence
            #   of mappings, this won't raise.
            if isinstance(op, (str, bytes)):
                raise InvalidJsonPatch("Document is expected to be sequence of "
                                       "operations, got a sequence of strings.",
                                       op=op)

            self._get_operation(op)
            # Keep validation errors tied to the original input, but expose
            # concrete, JSON-serializable operation dictionaries on success.
            self.patch[index] = _plain_operation(op, self.pointer_cls)

    def __str__(self):
        """str(self) -> self.to_string()"""
        return self.to_string()

    def __bool__(self):
        return bool(self.patch)

    def __iter__(self):
        return iter(self.patch)

    def __hash__(self):
        return hash(tuple(self._ops))

    def __eq__(self, other):
        if not isinstance(other, JsonPatch):
            return False
        return self._ops == other._ops

    @classmethod
    def from_string(cls, patch_str, loads=None, pointer_cls=JsonPointer):
        """Creates JsonPatch instance from string source.

        :param patch_str: JSON patch as raw string.
        :type patch_str: str

        :param loads: A function of one argument that loads a serialized
                      JSON string.
        :type loads: Callable

        :param pointer_cls: JSON pointer class to use.
        :type pointer_cls: Type[JsonPointer]

        :return: :class:`JsonPatch` instance.
        """
        json_loader = loads or cls.json_loader
        patch = json_loader(patch_str)
        return cls(patch, pointer_cls=pointer_cls)

    @classmethod
    def from_diff(
            cls, src, dst, optimization=True, dumps=None,
            pointer_cls=JsonPointer, generate_test_ops=False,
    ):
        """Creates JsonPatch instance based on comparison of two document
        objects. Json patch would be created for `src` argument against `dst`
        one. The resulting patch transforms `src` into `dst`, so it has to be
        applied to `src` (or to a document equal to it).

        Values in the patch are copied, so changing either input document
        afterwards does not change the generated patch.

        :param src: Source JSON document, including arrays and scalar values.
        :type src: object

        :param dst: Target JSON document, including arrays and scalar values.
        :type dst: object

        :param optimization: Generate move operations for matching values.
                             Set to False to use only add, remove and replace.
        :type optimization: bool

        :param dumps: A function of one argument that produces a serialized
                      JSON string.
        :type dumps: Callable

        :param pointer_cls: JSON pointer class to use. The paths of the
                            created operations are written with
                            :func:`path_join`, so they use its syntax.
        :type pointer_cls: Type[JsonPointer]

        :param generate_test_ops: Precede each ``remove`` and ``replace``
                                  operation by a ``test`` operation that checks
                                  the value it removes or replaces, so the patch
                                  fails on documents that differ from `src` there.
        :type generate_test_ops: bool

        :return: :class:`JsonPatch` instance.

        :raises TypeError: if the documents differ in, or inside of, an
                           object member whose name is not a string, such
                           as the ``1`` of ``{1: 'a'}``. The path of an
                           operation can't refer to such a member, which
                           does not exist in JSON. Other differences of
                           documents with such members are no problem.

        >>> src = {'foo': 'bar', 'numbers': [1, 3, 4, 8]}
        >>> dst = {'baz': 'qux', 'numbers': [1, 4, 7]}
        >>> patch = JsonPatch.from_diff(src, dst)
        >>> new = patch.apply(src)
        >>> new == dst
        True
        """
        json_dumper = dumps or cls.json_dumper
        builder = DiffBuilder(src, dst, json_dumper, pointer_cls=pointer_cls,
                              optimization=optimization,
                              generate_test_ops=generate_test_ops)
        builder._compare_values((), None, src, dst)
        ops = _json_copy(list(builder.execute()))
        return cls(ops, pointer_cls=pointer_cls)

    def to_string(self, dumps=None):
        """Returns patch set as JSON string."""
        json_dumper = dumps or self.json_dumper
        return json_dumper(self.patch)

    @property
    def _ops(self):
        return tuple(map(self._get_operation, self.patch))

    def apply(self, obj, in_place=False, atomic=False):
        """Applies the patch to a given object.

        :param obj: JSON document, including arrays and scalar values.
        :type obj: object

        :param in_place: Tweaks the way how patch would be applied - directly to
                         specified `obj` or to its copy.
        :type in_place: bool

        :param atomic: With ``in_place=True``, undo the changes of all
                       preceding operations if an operation fails, so that
                       `obj` is either fully patched or left unchanged. This
                       does not copy the document; it only keeps the values
                       that the patch removes or replaces until it is
                       applied. Patches with custom operations, whose
                       changes can't be undone, copy the document instead.
                       Exact restoration is guaranteed for documents of
                       plain dicts and lists; members that containers such
                       as ``defaultdict`` add when they are only read are
                       not removed again (see the tutorial). Without
                       ``in_place=True``, `obj` is never changed, so this
                       has no effect.
        :type atomic: bool

        :return: Resulting document. Use this return value even with
                 ``in_place=True``, because a root replacement returns a new
                 value rather than modifying the original container.
        """

        if not in_place:
            obj = copy.deepcopy(obj)
            atomic = False

        ops = self._ops

        if not atomic:
            for operation in ops:
                obj = operation.apply(obj)
            return obj

        if not all(map(_supports_journal, ops)):
            # The changes of custom operations can't be undone, so restore
            # the document from a copy instead
            saved = copy.deepcopy(obj)
            original = obj
            try:
                for operation in ops:
                    obj = operation.apply(obj)
            except BaseException:
                _restore(original, saved)
                raise
            return obj

        journal = _Journal()
        try:
            for operation in ops:
                obj = operation._apply(obj, journal)
        except BaseException:
            journal.rollback()
            raise

        return obj

    def attribution(self, approvals, pointer_cls=None):
        """Returns a read-only approval attribution of this patch.

        The patch is never applied. Every read and write path of every
        operation is mapped, in patch order, to the signed field ranges that
        cover it. See :func:`analyze_attribution`.

        :param approvals: The signed approvals, see :func:`analyze_attribution`.
        :param pointer_cls: JSON pointer class used for the approval ranges.
                            Defaults to the pointer class of this patch.
        :type pointer_cls: Type[JsonPointer] or None
        :rtype: AttributionReport
        """
        if pointer_cls is None:
            pointer_cls = self.pointer_cls
        return analyze_attribution(self, approvals, pointer_cls=pointer_cls)

    def _get_operation(self, operation):
        if not isinstance(operation, Mapping):
            raise InvalidJsonPatch("Operation must be an object", op=operation)

        if 'op' not in operation:
            raise InvalidJsonPatch("Operation does not contain 'op' member", op=operation)

        op = operation['op']

        if not isinstance(op, (str, bytes)):
            raise InvalidJsonPatch("Operation's op must be a string", op=operation)

        if op not in self.operations:
            raise InvalidJsonPatch("Unknown operation {0!r}".format(op), op=operation)

        cls = self.operations[op]
        return cls(operation, pointer_cls=self.pointer_cls)


class JsonPatchWithAppend(JsonPatch):
    """A JsonPatch with an optional, non-RFC string append operation.

    Each append operation requires full ``op``, ``path`` and ``value`` members.
    It appends a string suffix to an existing object member or array element.
    The standard JsonPatch class and module-level helpers remain RFC 6902 only.
    """

    operations = MappingProxyType(dict(JsonPatch.operations, append=AppendOperation))

    @classmethod
    def from_diff(cls, src, dst, optimization=True, dumps=None,
                  pointer_cls=JsonPointer, generate_test_ops=False):
        """Creates a patch, using append for string growth in object members.

        Root strings and scalar array elements retain standard diff behavior.
        Options follow JsonPatch.from_diff; optimization=False disables moves,
        while append remains enabled. With generate_test_ops=True, an append
        is preceded by a test of the original string.
        """
        json_dumper = dumps or cls.json_dumper
        builder = _AppendDiffBuilder(src, dst, json_dumper, pointer_cls=pointer_cls,
                                     optimization=optimization,
                                     generate_test_ops=generate_test_ops)
        builder._compare_values((), None, src, dst)
        ops = _json_copy(list(builder.execute()))
        return cls(ops, pointer_cls=pointer_cls)


class Access(Enum):
    """The kind of access an operation performs at a JSON Pointer.

    An operation can have both kinds at the same pointer: a ``move`` reads and
    removes its source. The kinds are separate, so an approval that signs only
    :attr:`READ` at a range never authorizes a write there by accident.
"""

    READ = 'read'
    """Observe a value without changing it (``test``, ``copy`` or ``move``
    source)."""

    WRITE = 'write'
    """Create, replace or delete a value (``add``, ``remove``, ``replace``,
    and both sides of a ``move``)."""


_ALL_ACCESS = frozenset(Access)


def _coerce_access(value):
    """Normalizes an Access member, or its string spelling."""
    if isinstance(value, Access):
        return value
    if isinstance(value, str):
        try:
            return Access(value.replace('_', '-'))
        except ValueError:
            raise ValueError("Unknown access kind {0!r}".format(value)) from None
    raise TypeError("Accesses must be Access members or strings")


def _coerce_accesses(accesses):
    """Normalizes a collection of access kinds, or None for all of them."""
    if accesses is None:
        return _ALL_ACCESS
    if isinstance(accesses, (Access, str)):
        return frozenset((_coerce_access(accesses),))
    try:
        return frozenset(_coerce_access(access) for access in accesses)
    except TypeError:
        raise TypeError(
            "Accesses must be an Access member, a string, or an iterable"
        ) from None


@dataclass(frozen=True)
class SignedRange:
    """A field range signed by one approver.

    The range is a JSON Pointer prefix: ``'/services/api'`` covers that
    location and every location below it, such as
    ``'/services/api/timeout'``. The empty pointer ``''`` covers the whole
    document. ``accesses`` defaults to every :class:`Access` kind; pass a
    collection (or a single member or string) to sign only some kinds.
"""

    path: str
    accesses: frozenset[Access] = _ALL_ACCESS

    def __post_init__(self):
        if not isinstance(self.path, str):
            pointer_path = getattr(self.path, 'path', None)
            if isinstance(pointer_path, str):
                object.__setattr__(self, 'path', pointer_path)
            else:
                raise TypeError(
                    "A signed range path must be a JSON Pointer string")
        object.__setattr__(self, 'accesses', _coerce_accesses(self.accesses))


def _normalize_ranges(ranges):
    """Accepts the convenient forms of signed ranges used by Approval."""
    if isinstance(ranges, (str, SignedRange)):
        entries = (ranges,)
    elif isinstance(ranges, Mapping):
        entries = tuple(
            SignedRange(path, accesses) for path, accesses in ranges.items()
        )
    else:
        entries = tuple(ranges)

    normalized = []
    for entry in entries:
        if isinstance(entry, SignedRange):
            normalized.append(entry)
        elif isinstance(entry, str):
            normalized.append(SignedRange(entry))
        elif isinstance(entry, Mapping):
            if 'path' not in entry:
                raise TypeError("A signed range needs a 'path' member")
            normalized.append(SignedRange(entry['path'], entry.get('accesses')))
        else:
            raise TypeError(
                "A signed range must be a SignedRange, a JSON Pointer string,"
                " or a mapping"
            )
    return tuple(normalized)


@dataclass(frozen=True)
class Approval:
    """The field ranges one approver signed.

    ``ranges`` may be a single pointer string, one :class:`SignedRange`, an
    iterable of either, or a mapping of pointer strings to access kinds (where
    ``None`` means all access kinds). For example, all of these are accepted::

        Approval('alice', '/services/api')
        Approval('alice', ['/services/api', '/shared'])
        Approval('alice', {'/services/api': None,
                           '/audit': {'read'}})

    Signature ranges are additive: if two ranges cover the same pointer, the
    access is granted when either range grants it. They are not deny rules.
    """

    name: str
    ranges: tuple[SignedRange, ...]

    def __post_init__(self):
        if not isinstance(self.name, str):
            raise TypeError("An approval name must be a string")
        object.__setattr__(self, 'ranges', _normalize_ranges(self.ranges))

    def to_dict(self):
        """Returns the approval as JSON-serializable data."""
        return {
            'name': self.name,
            'ranges': [
                {'path': signed.path,
                 'accesses': sorted(access.value for access in signed.accesses)}
                for signed in self.ranges
            ],
        }


@dataclass(frozen=True)
class AccessRecord:
    """One read or write that an operation actually performs.

    Records are ordered by :attr:`index`, then by the operation's own order.
    ``test`` produces only a :attr:`Access.READ` record and therefore never
    counts as a modification. A ``move`` produces a :attr:`Access.READ` and a
    :attr:`Access.WRITE` record at ``from`` and a :attr:`Access.WRITE` record
    at ``path``, so the two sides can be attributed to different approvers.
    """

    index: int
    operation: str
    path: str
    member: str
    access: Access

    @property
    def modifies(self):
        """Whether this access changes the document. :rtype: bool"""
        return self.access is not Access.READ

    def to_dict(self):
        """Returns the record as JSON-serializable data."""
        return {
            'index': self.index,
            'op': self.operation,
            'member': self.member,
            'path': self.path,
            'access': self.access.value,
            'modifies': self.modifies,
        }


# The access each standard operation needs at its ``path`` member. Operations
# with a ``from`` member are handled separately. Unknown operations are
# assumed to mutate, so an archive of only the final patch can still show
# which signed range would have to cover them.
_PATH_ACCESS = {
    'add': Access.WRITE,
    'remove': Access.WRITE,
    'replace': Access.WRITE,
    'append': Access.WRITE,
    'test': Access.READ,
}


def _pointer_path(path, pointer_cls):
    """Returns a JSON Pointer member as its string form."""
    if isinstance(path, pointer_cls):
        return path.path
    if isinstance(path, str):
        return path
    raise InvalidJsonPatch("A path member must be a JSON Pointer string")


def _operation_path(operation, member, pointer_cls):
    """Returns the string path of a required operation member."""
    if member not in operation:
        raise InvalidJsonPatch(
            "The operation does not contain a {0!r} member".format(member),
            op=operation)
    return _pointer_path(operation[member], pointer_cls)


def iter_patch_access(patch, pointer_cls=JsonPointer):
    """Yields the ordered :class:`AccessRecord` trajectory of `patch`.

    The analysis is static and read-only: the patch is not applied and no
    document values are read. Values carried by operations are not returned.

    The access kind follows the operation, not the net difference between
    two documents:

    - ``test`` needs :attr:`Access.READ` at ``path``;
    - ``add``, ``remove`` and ``replace`` need :attr:`Access.WRITE` at
      ``path``;
    - ``move`` needs :attr:`Access.READ` and :attr:`Access.WRITE` at ``from``
      and :attr:`Access.WRITE` at ``path``;
    - ``copy`` needs :attr:`Access.READ` at ``from`` and
      :attr:`Access.WRITE` at ``path``.

    Custom operations are assumed to write at ``path``. A ``test`` is a
    read-only observation even when its value equals the document; it is
    never counted as a modification.

    :param patch: A :class:`JsonPatch`, a serialized patch, or an iterable of
                  operation dictionaries.
    :param pointer_cls: JSON pointer class used to validate the pointers.
    :rtype: Iterator[AccessRecord]
    """
    if isinstance(patch, JsonPatch):
        pointer_cls = patch.pointer_cls
        operations = patch.patch
    elif isinstance(patch, (str, bytes)):
        operations = JsonPatch.from_string(patch, pointer_cls=pointer_cls).patch
    else:
        operations = list(patch)

    for index, operation in enumerate(operations):
        if not isinstance(operation, Mapping):
            raise InvalidJsonPatch("Operation must be an object", op=operation)
        if 'op' not in operation:
            raise InvalidJsonPatch(
                "Operation does not contain an 'op' member", op=operation)

        op = operation['op']
        if not isinstance(op, str):
            raise InvalidJsonPatch("Operation's op must be a string", op=operation)

        path = _operation_path(operation, 'path', pointer_cls)

        if op == 'move':
            from_path = _operation_path(operation, 'from', pointer_cls)
            yield AccessRecord(index, op, from_path, 'from', Access.READ)
            yield AccessRecord(index, op, from_path, 'from', Access.WRITE)
            yield AccessRecord(index, op, path, 'path', Access.WRITE)
            continue

        if op == 'copy':
            yield AccessRecord(index, op, _operation_path(operation, 'from',
                                                          pointer_cls),
                               'from', Access.READ)
            yield AccessRecord(index, op, path, 'path', Access.WRITE)
            continue

        yield AccessRecord(index, op, path, 'path',
                           _PATH_ACCESS.get(op, Access.WRITE))


def _approval_covers(approval, path, access, pointer_cls):
    """Whether one signed approval covers a path and access kind."""
    path_parts = tuple(pointer_cls(path).parts)
    for signed in approval.ranges:
        scope_parts = tuple(pointer_cls(signed.path).parts)
        if path_parts[:len(scope_parts)] == scope_parts \
                and access in signed.accesses:
            return True
    return False


def _minimal_cover_sets(requirements, approvals, pointer_cls):
    """Returns all inclusion-minimal approval sets covering `requirements`.

    Each requirement is a ``(path, Access)`` pair. Alternatives are retained
    in deterministic order (smaller sets first, then approver names). An
    empty result means no combination of the available approvals covers the
    requirements.
    """
    relevant = [approval for approval in approvals
                if any(_approval_covers(approval, path, access, pointer_cls)
                       for path, access in requirements)]

    covering = []
    for size in range(1, len(relevant) + 1):
        for chosen in combinations(relevant, size):
            if all(any(_approval_covers(approval, path, access, pointer_cls)
                       for approval in chosen)
                   for path, access in requirements):
                covering.append(frozenset(approval.name for approval in chosen))

    minimal = [candidate for candidate in covering
               if not any(other < candidate for other in covering)]
    ordered = sorted(minimal, key=lambda candidate: (
        len(candidate), tuple(sorted(candidate))))
    return tuple(tuple(sorted(candidate)) for candidate in ordered)


@dataclass(frozen=True)
class AccessAttribution:
    """A single access together with the approvals that cover it."""

    index: int
    operation: str
    path: str
    member: str
    access: Access
    candidates: tuple[tuple[str, ...], ...]

    @property
    def modifies(self):
        """Whether this access changes the document. :rtype: bool"""
        return self.access is not Access.READ

    @property
    def independent_approvers(self):
        """Names of approvals that cover this access on their own."""
        return tuple(candidate[0] for candidate in self.candidates
                     if len(candidate) == 1)

    @property
    def unattributed(self):
        """Whether no signed range covers this access. :rtype: bool"""
        return not self.candidates

    def to_dict(self):
        """Returns the attribution as JSON-serializable data."""
        return {
            'index': self.index,
            'op': self.operation,
            'member': self.member,
            'path': self.path,
            'access': self.access.value,
            'modifies': self.modifies,
            'candidates': [list(candidate) for candidate in self.candidates],
            'independent_approvers': list(self.independent_approvers),
            'unattributed': self.unattributed,
        }


@dataclass(frozen=True)
class OperationAttribution:
    """An operation and the minimal approval alternatives covering it.

    ``candidates`` contains every inclusion-minimal set of approvals whose
    signed ranges together cover all accesses of the operation. A singleton
    candidate means the operation can be independently approved by that
    approver. A larger candidate means the operation is only jointly covered;
    no member of that candidate can list the operation as an independent
    approval on its own.
    """

    index: int
    operation: str
    accesses: tuple[AccessAttribution, ...]
    candidates: tuple[tuple[str, ...], ...]

    @property
    def modifies(self):
        """Whether any access of this operation changes the document."""
        return any(access.modifies for access in self.accesses)

    @property
    def independent_approvers(self):
        """Names of approvals that cover the whole operation on their own."""
        return tuple(candidate[0] for candidate in self.candidates
                     if len(candidate) == 1)

    @property
    def joint_candidates(self):
        """Candidate alternatives that need more than one approval."""
        return tuple(candidate for candidate in self.candidates
                     if len(candidate) > 1)

    @property
    def unattributed(self):
        """Whether no combination of approvals covers the operation."""
        return not self.candidates

    def to_dict(self):
        """Returns the attribution as JSON-serializable data."""
        return {
            'index': self.index,
            'op': self.operation,
            'modifies': self.modifies,
            'candidates': [list(candidate) for candidate in self.candidates],
            'independent_approvers': list(self.independent_approvers),
            'joint_candidates': [list(candidate)
                                 for candidate in self.joint_candidates],
            'unattributed': self.unattributed,
            'accesses': [access.to_dict() for access in self.accesses],
        }


@dataclass(frozen=True)
class ApprovalReceipt:
    """The verification receipt of one approver.

    ``independent`` contains only modified operations that this approver
    covers on its own. Operations that are covered only by a joint
    alternative are in :attr:`joint`, never in :attr:`independent`.
    ``reads`` maps every read, such as a ``test`` or a ``copy`` source, to
    this approver's signed ranges; a read is never an approval of a
    modification.
    """

    approver: str
    independent: tuple[OperationAttribution, ...]
    joint: tuple[OperationAttribution, ...]
    reads: tuple[AccessAttribution, ...]

    def to_dict(self):
        """Returns the receipt as JSON-serializable data."""
        return {
            'approver': self.approver,
            'independent': [{'index': op.index, 'op': op.operation,
                             'candidates': [list(candidate)
                                            for candidate in op.candidates],
                             'accesses': [
                                 {'path': access.path,
                                  'member': access.member,
                                  'access': access.access.value,
                                  'candidates': [list(candidate)
                                                 for candidate in
                                                 access.candidates]}
                                 for access in op.accesses]}
                            for op in self.independent],
            'joint': [{'index': op.index, 'op': op.operation,
                       'candidates': [list(candidate)
                                      for candidate in op.candidates],
                       'accesses': [
                           {'path': access.path,
                            'member': access.member,
                            'access': access.access.value,
                            'candidates': [list(candidate)
                                           for candidate in
                                           access.candidates]}
                           for access in op.accesses]}
                      for op in self.joint],
            'reads': [access.to_dict() for access in self.reads],
        }


def _normalize_approvals(approvals):
    """Accepts Approval instances or a mapping of names to signed ranges."""
    if isinstance(approvals, Mapping):
        return tuple(Approval(name, ranges)
                     for name, ranges in approvals.items())
    normalized = tuple(approvals)
    if not all(isinstance(approval, Approval) for approval in normalized):
        raise TypeError("approvals must be Approval instances or a mapping")
    return normalized


class AttributionReport:
    """A read-only, order-preserving attribution of a patch to approvals.

    The report maps every actual read and write to its signed field ranges,
    keeps all minimal approval alternatives and never applies the patch. Use
    :func:`analyze_attribution` (or :meth:`JsonPatch.attribution`) to create
    one.

    >>> report = analyze_attribution(
    ...     JsonPatch([{'op': 'replace', 'path': '/a', 'value': 1}]),
    ...     [Approval('alice', '/a')])
    >>> report.operations[0].candidates
    (('alice',),)
    >>> report.for_approver('alice').independent[0].index
    0
    """

    def __init__(self, patch, approvals, pointer_cls=JsonPointer):
        if isinstance(patch, JsonPatch):
            pointer_cls = patch.pointer_cls
        self.pointer_cls = pointer_cls
        self.approvals = _normalize_approvals(approvals)

        names = [approval.name for approval in self.approvals]
        if len(names) != len(set(names)):
            raise ValueError("Approval names must be unique")

        records = tuple(iter_patch_access(patch, pointer_cls=pointer_cls))
        accesses = []
        for record in records:
            candidates = _minimal_cover_sets(((record.path, record.access),),
                                             self.approvals, pointer_cls)
            accesses.append(AccessAttribution(
                record.index, record.operation, record.path, record.member,
                record.access, candidates))

        grouped = []
        for record in records:
            if not grouped or grouped[-1][0].index != record.index:
                grouped.append((record, [record]))
            else:
                grouped[-1][1].append(record)

        operations = []
        for first, group in grouped:
            operation_accesses = tuple(
                access for access in accesses if access.index == first.index)
            requirements = tuple(
                (access.path, access.access) for access in operation_accesses)
            candidates = _minimal_cover_sets(requirements, self.approvals,
                                             pointer_cls)
            operations.append(OperationAttribution(
                first.index, first.operation, operation_accesses, candidates))

        self.accesses = tuple(accesses)
        self.operations = tuple(operations)

    @property
    def modifications(self):
        """Modified operations, in patch order. :rtype: tuple"""
        return tuple(op for op in self.operations if op.modifies)

    @property
    def read_only(self):
        """Operations that perform no modification, such as ``test``."""
        return tuple(op for op in self.operations if not op.modifies)

    @property
    def unattributed(self):
        """Modified operations that no approval combination covers."""
        return tuple(op for op in self.modifications if op.unattributed)

    @property
    def unattributed_accesses(self):
        """Individual accesses that no signed range covers."""
        return tuple(access for access in self.accesses if access.unattributed)

    @property
    def global_candidates(self):
        """Minimal approval alternatives covering every modification.

        This is a secondary, whole-patch view. The per-operation candidates
        remain the authoritative attribution, as different operations can
        have different alternatives.
        """
        requirements = tuple(
            (access.path, access.access)
            for operation in self.modifications
            for access in operation.accesses)
        if not requirements:
            return ()
        return _minimal_cover_sets(requirements, self.approvals,
                                   self.pointer_cls)

    def for_approver(self, name):
        """Returns the :class:`ApprovalReceipt` for one approver.

        :raises KeyError: if `name` is not one of the approvals.
        """
        if name not in {approval.name for approval in self.approvals}:
            raise KeyError(name)

        independent = []
        joint = []
        for operation in self.modifications:
            if (name,) in operation.candidates:
                independent.append(operation)
            elif any(name in candidate for candidate in operation.candidates
                     if len(candidate) > 1):
                joint.append(operation)

        reads = tuple(
            access for access in self.accesses
            if not access.modifies and (name,) in access.candidates)
        return ApprovalReceipt(name, tuple(independent), tuple(joint), reads)

    def receipts(self):
        """Returns a mapping from approver name to its receipt."""
        return {approval.name: self.for_approver(approval.name)
                for approval in self.approvals}

    def to_dict(self):
        """Returns the complete report as JSON-serializable data.

        Only structural facts are included: operation indices, names, paths,
        members and access kinds. Operation values and document contents are
        never exposed.
        """
        return {
            'approvals': [approval.to_dict() for approval in self.approvals],
            'accesses': [access.to_dict() for access in self.accesses],
            'operations': [operation.to_dict()
                           for operation in self.operations],
            'modifications': [operation.index
                              for operation in self.modifications],
            'read_only': [operation.index for operation in self.read_only],
            'unattributed': [operation.index
                             for operation in self.unattributed],
            'unattributed_accesses': [
                {'index': access.index, 'op': access.operation,
                 'path': access.path, 'access': access.access.value}
                for access in self.unattributed_accesses],
            'global_candidates': [list(candidate)
                                  for candidate in self.global_candidates],
            'receipts': {name: receipt.to_dict()
                         for name, receipt in self.receipts().items()},
        }


def analyze_attribution(patch, approvals, pointer_cls=JsonPointer):
    """Maps a patch's reads and writes to signed approval ranges.

    The analysis is static and read-only: it never applies the patch, never
    mutates it and never reads a document. It uses only the final JSON Patch
    and the field ranges signed by the approvers.

    Each operation is checked in patch order. A ``test`` contributes only a
    read; it is never counted as a modification. A ``move`` contributes a
    detaching access at ``from`` and an attaching access at ``path``, so its
    source and destination can belong to different approvers. All
    inclusion-minimal approval alternatives are retained, not just the first
    one. An operation that no single approver covers is not listed as an
    independent approval in any one receipt; it appears only in the joint
    section of the receipts of the approvals needed to cover it.

    :param patch: A :class:`JsonPatch`, a serialized patch, or an iterable of
                  operation dictionaries.
    :param approvals: :class:`Approval` instances, or a mapping of approver
                      names to their signed ranges.
    :param pointer_cls: JSON pointer class used for operation and approval
                        pointers.
    :rtype: AttributionReport

    >>> analyze_attribution(
    ...     JsonPatch([{'op': 'test', 'path': '/a', 'value': 1}]),
    ...     [Approval('alice', '/a')]).operations[0].modifies
    False
    """
    return AttributionReport(patch, approvals, pointer_cls=pointer_cls)


def blame_patch(patch, approvals, pointer_cls=JsonPointer):
    """Alias of :func:`analyze_attribution`."""
    return analyze_attribution(patch, approvals, pointer_cls=pointer_cls)


class DiffBuilder:

    def __init__(self, src_doc, dst_doc, dumps=json.dumps, pointer_cls=JsonPointer,
                 optimization=True, generate_test_ops=False):
        self.dumps = dumps
        # json.dumps builds a JSONEncoder for every call; the default dumps
        # is called once per added and removed value, so cache its encoder
        self._canonical_dumps = (json.JSONEncoder(sort_keys=True).encode
                                 if dumps is json.dumps else None)
        self.pointer_cls = pointer_cls
        self.optimization = optimization
        self.generate_test_ops = generate_test_ops
        # the index of the test operation preceding a remove operation, by
        # the id of the remove operation
        self.remove_tests = {}
        self.index_storage = [{}, {}]
        self.__root = root = []
        self.src_doc = src_doc
        self.dst_doc = dst_doc
        # the _ArrayItems of each array, by the location of the array
        self.arrays = {}
        root[:] = [root, root, None]

    def _move_key(self, value):
        """ A key of value, which is equal for values that are equal in JSON,
        so that e.g. [1] is not moved where [true] is added """
        if self._canonical_dumps is not None:
            try:
                # sort_keys gives the same string as _sorted_members for JSON
                # documents, without building a sorted copy of every added or
                # removed subtree
                return self._canonical_dumps(value)
            except (TypeError, ValueError, RecursionError):
                # Values like UserDict and UserList are normalized by
                # _sorted_members, but the encoder cannot serialize them as
                # they are, so fall through to the generic path below
                pass
        try:
            # Serialized like in _differing_runs
            return self.dumps(_sorted_members(value))
        except (TypeError, ValueError, RecursionError):
            # Values that cannot be serialized, e.g. as they contain
            # themselves, are only moved where they are added unchanged
            return id(value)

    def store_index(self, value, index, st):
        if not self.optimization:
            return
        storage = self.index_storage[st]
        storage.setdefault(self._move_key(value), []).append(index)

    def take_index(self, value, st):
        if not self.optimization:
            return None
        stored = self.index_storage[st].get(self._move_key(value))
        if stored:
            return stored.pop()

    def insert(self, op):
        root = self.__root
        last = root[0]
        last[1] = root[0] = [last, root, op]
        return root[0]

    def remove(self, index):
        link_prev, link_next, _ = index
        link_prev[1] = link_next
        link_next[0] = link_prev
        index[:] = []

    def __iter__(self):
        root = self.__root
        curr = root[1]
        while curr is not root:
            yield curr[2]
            curr = curr[1]

    def execute(self):
        operations = list(self._replay())
        i = 0
        while i < len(operations):
            if i + 1 < len(operations):
                op_first, op_second = operations[i], operations[i + 1]
                if op_first['path'] == op_second['path'] and \
                        op_first['op'] == 'remove' and \
                        op_second['op'] == 'add':
                    yield {
                        'op': 'replace',
                        'path': self._path(op_second['path']),
                        'value': op_second['value'],
                    }
                    i += 2
                    continue

            operation = operations[i]
            for member in ('from', 'path'):
                if member in operation:
                    operation[member] = self._path(operation[member])
            yield operation
            i += 1

    def _path(self, parts):
        """ The path of an operation, in the syntax of pointer_cls """
        for part in parts:
            if isinstance(part, _NonStringKey):
                raise TypeError(
                    "can't create an operation for the object member "
                    "{0!r}: its name is not a string, which the path of an "
                    "operation can't refer to".format(part.key))
        return path_join(parts, self.pointer_cls)

    def _replay(self):
        """ Applies the operations to the arrays of the source document, and
        returns them with the array indices at which they apply """
        for items in self.arrays.values():
            items.reset()

        for op in self:
            operation = dict(op)
            # 'from' is removed before 'path' is added
            if 'from' in op:
                operation['from'] = self._parts(op['from'])
                self._set_present(op['from'], False)

            operation['path'] = self._parts(op['path'])
            if op['op'] == 'remove':
                self._set_present(op['path'], False)
            elif op['op'] in ('add', 'move'):
                self._set_present(op['path'], True)

            yield operation

    def _array_items(self, location):
        """ The _ArrayItems of the array at location """
        items = self.arrays.get(location)
        if items is None:
            items = self.arrays[location] = _ArrayItems()
        return items

    def _location(self, parts):
        """ The location of parts in the current document """
        location = ()
        for part in parts:
            if isinstance(part, int):
                part = self._array_items(location).at(part)
            location += (part,)
        return location

    def _new_location(self, path, key):
        """ The location of an item inserted at key of the container at path
        of the current document """
        location = self._location(path)
        if isinstance(key, int):
            key = self._array_items(location).insert(key)
        return _path_join(location, key)

    def _parts(self, location):
        """ The parts of location in the current document. If location is an
        array item that is not in the array, its index is where it would be
        if it was. """
        return tuple(part.index() if isinstance(part, _ArrayItem) else part
                     for part in location)

    def _set_present(self, location, present):
        """ Adds the array item at location to the current document, or
        removes it, if not present """
        item = location[-1] if location else None
        if isinstance(item, _ArrayItem):
            if present:
                item.array.add(item)
            else:
                item.array.remove(item)

    def _item_added(self, path, key, item):
        target = _path_join(path, key)
        index = self.take_index(item, _ST_REMOVE)
        if index is not None:
            removed = index[2]['path']
            # where the removed item is if it is not removed
            source = self._parts(removed)
            # RFC 6902 does not allow moving a value into its own children
            if not _is_inside(target, source):
                # the value is moved rather than removed, so it is not tested
                test_index = self.remove_tests.pop(id(index[2]), None)
                if test_index is not None:
                    self.remove(test_index)
                self.remove(index)
                if source != target:
                    self.insert({'op': 'move', 'from': removed,
                                 'path': self._new_location(path, key)})
                else:
                    # the removed item stays where the added one would be
                    self._set_present(removed, True)
                return

        new_index = self.insert({'op': 'add',
                                 'path': self._new_location(path, key),
                                 'value': item})
        self.store_index(item, new_index, _ST_ADD)

    def _item_removed(self, path, key, item):
        source = _path_join(path, key)
        location = self._location(source)
        index = self.take_index(item, _ST_ADD)
        if index is not None:
            added_location = index[2]['path']
            added = self._parts(added_location)
            # The documents are compared in order, so the added item is in
            # the part compared already: it is in front of the removed one,
            # and neither inside it nor moved by removing it
            self.remove(index)
            if _without_item(source, added) != added:
                self._set_present(location, False)
                self.insert({'op': 'move', 'from': location,
                             'path': added_location})
            else:
                # the removed item stays where the added one would be
                self._set_present(added_location, False)
            return

        test_index = self._insert_test(location, item)
        self._set_present(location, False)
        new_index = self.insert({'op': 'remove', 'path': location})
        if test_index is not None:
            self.remove_tests[id(new_index[2])] = test_index
        self.store_index(item, new_index, _ST_REMOVE)

    def _insert_test(self, location, value):
        """ Inserts a test operation that checks the value at location, if
        test operations are generated """
        if self.generate_test_ops:
            # like all values, it is copied when the patch is created
            return self.insert({'op': 'test', 'path': location,
                                'value': value})

    def _item_replaced(self, path, key, item, old_item):
        location = self._location(_path_join(path, key))
        self._insert_test(location, old_item)
        self.insert({
            'op': 'replace',
            'path': location,
            'value': item,
        })

    def _compare_dicts(self, path, src, dst):
        added_keys = [key for key in dst if key not in src]
        removed_keys = [key for key in src if key not in dst]
        intersection = [key for key in src if key in dst]

        for key in removed_keys:
            self._item_removed(path, _member_name(key), src[key])

        for key in added_keys:
            self._item_added(path, _member_name(key), dst[key])

        for key in intersection:
            self._compare_values(path, _member_name(key), src[key], dst[key])

    def _differing_runs(self, src, dst):
        """ Returns (i1, i2, j1, j2) for each run of items src[i1:i2] that is
        replaced by dst[j1:j2], between runs of items that both lists have.

        Without matching up the items they both have, inserting an item in
        front of arrays or objects would change all of them that follow. """
        try:
            # Serialized like in _compare_values, so e.g. 1 and True differ,
            # but independent of the order of object members
            src_keys = [self.dumps(_sorted_members(item)) for item in src]
            dst_keys = [self.dumps(_sorted_members(item)) for item in dst]
        except (TypeError, ValueError, RecursionError):
            # Items that cannot be serialized are compared by position
            return [(0, len(src), 0, len(dst))]

        # Only what is between the common start and end is matched up
        shorter = min(len(src), len(dst))
        start = 0
        while start < shorter and src_keys[start] == dst_keys[start]:
            start += 1
        common_end = 0
        while common_end < shorter - start and \
                src_keys[-1 - common_end] == dst_keys[-1 - common_end]:
            common_end += 1
        src_end, dst_end = len(src) - common_end, len(dst) - common_end

        # How many operations replacing src[i1:i2] by dst[j1:j2] takes
        def cost(i1, i2, j1, j2):
            return abs((i2 - i1) - (j2 - j1)) + sum(
                _positional_cost(src[i], dst[j])
                for i, j in zip(range(i1, i2), range(j1, j2))
                if src_keys[i] != dst_keys[j])

        by_position = (start, src_end, start, dst_end)
        position_cost = cost(*by_position)

        # Matching up all items can take time proportional to the product of
        # the list lengths. For longer lists SequenceMatcher does not match
        # up items that are frequent in them, unless next to other matches
        exact = (src_end - start) * (dst_end - start) <= _EXACT_MATCH_LIMIT
        if not exact:
            # It still compares each item with the equal items of the other
            # list that are not frequent, which takes quadratic time for long
            # lists of repeated items. Comparing by position takes quadratic
            # time in its operations as well, as the diff turns them into
            # moves, so matching up may only take about as long
            counts = collections.Counter(dst_keys[start:dst_end])
            comparisons = sum(counts[key] for key in src_keys[start:src_end])
            if comparisons > max(_EXACT_MATCH_LIMIT, position_cost ** 2):
                return [by_position]

        matcher = SequenceMatcher(None, src_keys[start:src_end],
                                  dst_keys[start:dst_end], autojunk=not exact)
        runs = [(start + i1, start + i2, start + j1, start + j2)
                for tag, i1, i2, j1, j2 in matcher.get_opcodes()
                if tag != 'equal']

        # Items can be equal by chance, and matching them up can take more
        # operations than comparing by position: for [2, 3, 5] and [3, 3, 4]
        # it removes 2, replaces 5 and adds 4 instead of replacing 2 and 5.
        # It can also pair up arrays or objects that differ in more members.
        if sum(cost(*run) for run in runs) > position_cost:
            return [by_position]

        return runs

    def _compare_lists(self, path, src, dst):
        # The list has become dst[:j1] + src[i1:] when a run is compared, so
        # src[i1] is at index j1
        for i1, i2, j1, j2 in self._differing_runs(src, dst):
            paired = min(i2 - i1, j2 - j1)
            for key in range(j1, j1 + paired):
                old, new = src[i1 + key - j1], dst[key]
                if isinstance(old, MutableMapping) and \
                        isinstance(new, MutableMapping):
                    self._compare_dicts(_path_join(path, key), old, new)

                elif isinstance(old, MutableSequence) and \
                        isinstance(new, MutableSequence):
                    self._compare_lists(_path_join(path, key), old, new)

                # To ensure we catch changes to JSON, we can't rely on a
                # simple old == new, because it would not recognize the
                # difference between 1 and True, among other things.
                elif self.dumps(old) == self.dumps(new):
                    continue

                else:
                    self._item_removed(path, key, old)
                    self._item_added(path, key, new)

            for old in src[i1 + paired:i2]:
                self._item_removed(path, j1 + paired, old)

            for key in range(j1 + paired, j2):
                self._item_added(path, key, dst[key])

    def _compare_values(self, path, key, src, dst):
        if isinstance(src, MutableMapping) and \
                isinstance(dst, MutableMapping):
            self._compare_dicts(_path_join(path, key), src, dst)

        elif isinstance(src, MutableSequence) and \
                isinstance(dst, MutableSequence):
            self._compare_lists(_path_join(path, key), src, dst)

        # To ensure we catch changes to JSON, we can't rely on a simple
        # src == dst, because it would not recognize the difference between
        # 1 and True, among other things. Using json.dumps is the most
        # fool-proof way to ensure we catch type changes that matter to JSON
        # and ignore those that don't. The performance of this could be
        # improved by doing more direct type checks, but we'd need to be
        # careful to accept type changes that don't matter when JSONified.
        elif self.dumps(src) == self.dumps(dst):
            return

        else:
            self._item_replaced(path, key, dst, src)


class _AppendDiffBuilder(DiffBuilder):

    def _item_replaced(self, path, key, item, old_item):
        if (path or key is not None) and isinstance(old_item, str) and \
                isinstance(item, str) and len(item) > len(old_item) and \
                item.startswith(old_item):
            location = self._location(_path_join(path, key))
            self._insert_test(location, old_item)
            self.insert({'op': 'append', 'path': location,
                         'value': item[len(old_item):]})
        else:
            super()._item_replaced(path, key, item, old_item)


class _NonStringKey(str):
    """ Takes the place of an object key that is not a string in the parts
    of an operation.

    A path can only refer to members whose names are strings: '/1' is the
    member '1', not the member 1. Members with other names are compared like
    all others, as nothing is wrong unless they differ; an operation for
    such a member, or for something in it, can't be written, though (see
    DiffBuilder._path). """

    def __new__(cls, key):
        self = super().__new__(cls, key)
        self.key = key
        return self

    # The member 1 is not the member '1', which this is equal to as a str
    def __eq__(self, other):
        return isinstance(other, _NonStringKey) and self.key == other.key

    def __ne__(self, other):
        return not self == other

    def __hash__(self):
        return hash(self.key)


def _member_name(key):
    """ The part of an operation for the object key """
    return key if isinstance(key, str) else _NonStringKey(key)


def _positional_cost(old, new):
    """ Estimates how many operations change old into new, if the items of
    arrays are compared by position """
    if old == new:
        return 0
    if isinstance(old, MutableMapping) and isinstance(new, MutableMapping):
        return sum(_positional_cost(old[key], new[key]) if key in new else 1
                   for key in old) + sum(key not in old for key in new)
    if isinstance(old, MutableSequence) and isinstance(new, MutableSequence):
        return abs(len(old) - len(new)) + sum(
            _positional_cost(*items) for items in zip(old, new))
    return 1


def _json_equal(first, second):
    """ Compares values the way RFC 6902, 4.6 does: numbers by value, but
    literals like true only with themselves, which Python considers equal to
    1, and arrays and objects member by member """
    if isinstance(first, bool) or isinstance(second, bool):
        return isinstance(first, bool) and isinstance(second, bool) and \
            first == second
    if isinstance(first, Mapping) and isinstance(second, Mapping):
        return len(first) == len(second) and all(
            key in second and _json_equal(first[key], second[key])
            for key in first)
    if isinstance(first, Sequence) and isinstance(second, Sequence) and \
            not isinstance(first, (str, bytes)) and \
            not isinstance(second, (str, bytes)):
        return len(first) == len(second) and all(
            _json_equal(*items) for items in zip(first, second))
    return first == second


def _json_copy(value, memo=None):
    """ Copies a JSON value like copy.deepcopy, but without the generic
    dispatch for dicts, lists and scalars, which dominate patch creation.

    Values that are not plain JSON containers keep the copy.deepcopy
    behaviour, and shared references are preserved through memo. """
    if value is None or type(value) in (str, int, float, bool):
        return value
    if memo is None:
        memo = {}
    value_id = id(value)
    copied = memo.get(value_id)
    if copied is not None:
        return copied
    value_type = type(value)
    if value_type is dict:
        # memo must hold the new dict before the children are copied, so
        # that self-referential documents terminate like copy.deepcopy
        copied = memo[value_id] = {}
        for key, item in value.items():
            # copy.deepcopy copies the keys too, through the same memo, so
            # that a key and a value that are the same object stay shared
            copied[_json_copy(key, memo)] = _json_copy(item, memo)
        return copied
    if value_type is list:
        copied = memo[value_id] = []
        copied.extend(_json_copy(item, memo) for item in value)
        return copied
    return copy.deepcopy(value, memo)


def _sorted_members(value):
    """ Copies the arrays and objects in value, with the members of objects
    sorted by key """
    # Most values are scalars, so they are checked for first
    if value is None or isinstance(value, (str, int, float)):
        return value
    if isinstance(value, MutableMapping):
        return {key: _sorted_members(value[key]) for key in sorted(value)}
    if isinstance(value, MutableSequence):
        return [_sorted_members(item) for item in value]
    return value


# The DiffBuilder works with parts, which are tuples of object keys (str) and
# array indices (int), and with locations, in which _ArrayItem objects take
# the place of array indices. Operations keep locations: when a move replaces
# an earlier 'add' or 'remove', the array indices in the operations after it
# change, but their locations do not.


class _ArrayItem:
    """ An item that an array has at some point of the diff """

    __slots__ = ('array', 'label', 'initial')

    def __init__(self, array, label, initial):
        self.array = array
        self.label = label
        # if the item is in the array of the source document
        self.initial = initial

    def index(self):
        """ The index of the item in the array, or the index it would have if
        it was in the array """
        return bisect.bisect_left(self.array.present_labels, self.label)


class _ArrayItems:
    """ All items that an array has at some point of the diff, and the items
    that it has at the moment, both ordered by their labels.

    The array has its items in this order at every point of the diff, also
    when a move later replaces the 'add' or 'remove' of an item. So an item
    inserted at an index is put directly after the item before it in the
    array: inserting at the index of a removed item inserts before it, if a
    move replaces its 'remove' later. """

    # how far apart the labels of items inserted one after the other are
    step = 1 << 16
    # how far apart labels are at the start and at the ends
    gap = 1 << 32

    def __init__(self):
        self.items = []
        self.labels = []
        self.present = []
        self.present_labels = []

    def at(self, index):
        """ The item at index of the array """
        # the items of the source document follow the items that the diff
        # has dealt with, so they are only created when needed
        while len(self.present) <= index:
            label = self.labels[-1] + self.gap if self.labels else 0
            item = _ArrayItem(self, label, True)
            self.items.append(item)
            self.labels.append(label)
            self.present.append(item)
            self.present_labels.append(label)

        return self.present[index]

    def insert(self, index):
        """ Inserts a new item at index of the array, and returns it """
        position = 0
        if index:
            position = bisect.bisect_right(self.labels,
                                           self.at(index - 1).label)

        if position == 0 or position == len(self.labels):
            if not self.labels:
                label = 0
            elif position == 0:
                label = self.labels[0] - self.gap
            else:
                label = self.labels[-1] + self.gap

        else:
            if self.labels[position] - self.labels[position - 1] < 2:
                self._relabel()
            low, high = self.labels[position - 1], self.labels[position]
            label = low + min(self.step, (high - low) // 2)

        item = _ArrayItem(self, label, False)
        self.items.insert(position, item)
        self.labels.insert(position, label)
        self.add(item)
        return item

    def _relabel(self):
        self.labels = [i * self.gap for i in range(len(self.items))]
        for item, label in zip(self.items, self.labels):
            item.label = label
        self.present_labels = [item.label for item in self.present]

    def add(self, item):
        """ Adds item to the array """
        position = bisect.bisect_left(self.present_labels, item.label)
        self.present.insert(position, item)
        self.present_labels.insert(position, item.label)

    def remove(self, item):
        """ Removes item from the array """
        position = bisect.bisect_left(self.present_labels, item.label)
        del self.present[position]
        del self.present_labels[position]

    def reset(self):
        """ Changes the array back to its items in the source document """
        self.present = [item for item in self.items if item.initial]
        self.present_labels = [item.label for item in self.present]


def _path_join(path, key):
    if key is None:
        return path

    return path + (key,)


def _to_pointer(path):
    """ Fast path of path_join for JsonPointer """
    return ''.join('/' + str(part).replace('~', '~0').replace('/', '~1')
                   for part in path)


def _is_prefix(sub_parts, parts):
    return sub_parts == parts[:len(sub_parts)]


def _is_inside(parts, container):
    return len(parts) > len(container) and _is_prefix(container, parts)


def _shift(parts, depth, offset):
    return parts[:depth] + (parts[depth] + offset,) + parts[depth + 1:]


def _without_item(parts, location):
    """ Changes parts, which assumes that there is an item at location, to
    the item missing """
    depth = len(location) - 1
    if isinstance(location[-1], int) and _is_inside(parts, location[:-1]) \
            and parts[depth] > location[-1]:
        return _shift(parts, depth, -1)

    return parts


def _to_existing_last(pointer, doc):
    """Resolve pointer like JsonPointer.to_last, for a location that has to
    exist.

    The '-' of an array refers to the nonexistent element after its last one.
    """
    subobj, part = pointer.to_last(doc)

    if part == '-' and isinstance(subobj, Sequence):
        raise JsonPointerException("invalid array index '{0}'".format(part))

    return subobj, part
