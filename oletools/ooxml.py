#!/usr/bin/env python3

""" Common operations for OpenXML files (docx, xlsx, pptx, ...)

This is mostly based on ECMA-376 (5th edition, Part 1)
http://www.ecma-international.org/publications/standards/Ecma-376.htm

See also: Notes on Microsoft's implementation of ECMA-376: [MS-0E376]

.. codeauthor:: Intra2net AG <info@intra2net>
License: BSD, see source code or documentation

ooxml is part of the python-oletools package:
http://www.decalage.info/python/oletools
"""

# === LICENSE =================================================================

# ooxml is copyright (c) 2017-2020 Philippe Lagadec (http://www.decalage.info)
# All rights reserved.
#
# Redistribution and use in source and binary forms, with or without
# modification, are permitted provided that the following conditions are met:
#
#  * Redistributions of source code must retain the above copyright notice,
#    this list of conditions and the following disclaimer.
#  * Redistributions in binary form must reproduce the above copyright notice,
#    this list of conditions and the following disclaimer in the documentation
#    and/or other materials provided with the distribution.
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

# -----------------------------------------------------------------------------
# CHANGELOG:
# 2018-12-06       CH: - ensure stdout can handle unicode

__version__ = '0.54.2'

# -- TODO ---------------------------------------------------------------------

# TODO: may have to tell apart single xml types: office2003 looks much different
#       than 2006+ --> DOCTYPE_*_XML2003
# TODO: check what is duplicate here with oleid, maybe merge some day?
# TODO: "xml2003" == "flatopc"? (No)


# -- IMPORTS ------------------------------------------------------------------

import sys
from oletools.common.log_helper import log_helper
from oletools.common.io_encoding import uopen
from zipfile import ZipFile, BadZipfile, is_zipfile
from os.path import splitext
import io
import re
import hashlib
import posixpath
try:
    from urllib.parse import unquote
except ImportError:      # Python 2
    from urllib import unquote

# import lxml or ElementTree for XML parsing:
try:
    # lxml: best performance for XML processing
    import lxml.etree as ET
except ImportError:
    import xml.etree.cElementTree as ET

###############################################################################
# CONSTANTS
###############################################################################


logger = log_helper.get_or_create_silent_logger('ooxml')

#: subfiles that have to be part of every ooxml file
FILE_CONTENT_TYPES = '[Content_Types].xml'
FILE_RELATIONSHIPS = '_rels/.rels'

#: start of content type attributes
CONTENT_TYPES_EXCEL = (
    'application/vnd.openxmlformats-officedocument.spreadsheetml.',
    'application/vnd.ms-excel.',
)
CONTENT_TYPES_WORD = (
    'application/vnd.openxmlformats-officedocument.wordprocessingml.',
)
CONTENT_TYPES_PPT = (
    'application/vnd.openxmlformats-officedocument.presentationml.',
)

#: other content types (currently unused)
CONTENT_TYPES_NEUTRAL = (
    'application/xml',
    'application/vnd.openxmlformats-package.relationships+xml',
    'application/vnd.openxmlformats-package.core-properties+xml',
    'application/vnd.openxmlformats-officedocument.theme+xml',
    'application/vnd.openxmlformats-officedocument.extended-properties+xml'
)

#: constants used to determine type of single-xml files
OFFICE_XML_PROGID_REGEX = r'<\?mso-application progid="(.*)"\?>'
WORD_XML_PROG_ID = 'Word.Document'
EXCEL_XML_PROG_ID = 'Excel.Sheet'

#: constants for document type
DOCTYPE_WORD = 'word'
DOCTYPE_EXCEL = 'excel'
DOCTYPE_POWERPOINT = 'powerpoint'
DOCTYPE_NONE = 'none'
DOCTYPE_MIXED = 'mixed'
DOCTYPE_WORD_XML = 'word-xml'
DOCTYPE_EXCEL_XML = 'excel-xml'
DOCTYPE_WORD_XML2003 = 'word-xml2003'
DOCTYPE_EXCEL_XML2003 = 'excel-xml2003'


###############################################################################
# HELPERS
###############################################################################


def debug_str(elem):
    """ for debugging: print an element """
    if elem is None:
        return u'None'
    if elem.tag[0] == '{' and elem.tag.count('}') == 1:
        parts = ['[tag={{...}}{0}'.format(elem.tag[elem.tag.index('}')+1:]), ]
    else:
        parts = ['[tag={0}'.format(elem.tag), ]
    if elem.text:
        parts.append(u'text="{0}"'.format(elem.text.replace('\n', '\\n')))
    if elem.tail:
        parts.append(u'tail="{0}"'.format(elem.tail.replace('\n', '\\n')))
    for key, value in elem.attrib.items():
        parts.append(u'{0}="{1}"'.format(key, value))
        if key == 'ContentType':
            if value.startswith(CONTENT_TYPES_EXCEL):
                parts[-1] += u'-->xls'
            elif value.startswith(CONTENT_TYPES_WORD):
                parts[-1] += u'-->doc'
            elif value.startswith(CONTENT_TYPES_PPT):
                parts[-1] += u'-->ppt'
            elif value in CONTENT_TYPES_NEUTRAL:
                parts[-1] += u'-->_'
            else:
                parts[-1] += u'!!!'

    text = u', '.join(parts)
    if len(text) > 150:
        return text[:147] + u'...]'
    return text + u']'


def isstr(some_var):
    """ version-independent test for isinstance(some_var, (str, unicode)) """
    if sys.version_info.major == 2:
        return isinstance(some_var, basestring)  # true for str and unicode   # pylint: disable=undefined-variable
    return isinstance(some_var, str)         # there is no unicode


###############################################################################
# INFO ON FILES
###############################################################################


def get_type(filename):
    """ return one of the DOCTYPE_* constants or raise error """
    parser = XmlParser(filename)
    if parser.is_single_xml():
        match = None
        with uopen(filename, 'r') as handle:
            match = re.search(OFFICE_XML_PROGID_REGEX, handle.read(1024))
        if not match:
            return DOCTYPE_NONE
        prog_id = match.groups()[0]
        if prog_id == WORD_XML_PROG_ID:
            return DOCTYPE_WORD_XML
        if prog_id == EXCEL_XML_PROG_ID:
            return DOCTYPE_EXCEL_XML
        return DOCTYPE_NONE

    is_doc = False
    is_xls = False
    is_ppt = False
    try:
        for _, elem, _ in parser.iter_xml(FILE_CONTENT_TYPES):
            logger.debug(u'  ' + debug_str(elem))
            try:
                content_type = elem.attrib['ContentType']
            except KeyError:         # ContentType not an attr
                continue
            is_xls |= content_type.startswith(CONTENT_TYPES_EXCEL)
            is_doc |= content_type.startswith(CONTENT_TYPES_WORD)
            is_ppt |= content_type.startswith(CONTENT_TYPES_PPT)
    except BadOOXML as oo_err:
        if oo_err.more_info.startswith('invalid subfile') and \
                FILE_CONTENT_TYPES in oo_err.more_info:
            # no FILE_CONTENT_TYPES in zip, so probably no ms office xml.
            return DOCTYPE_NONE
        raise

    if is_doc and not is_xls and not is_ppt:
        return DOCTYPE_WORD
    if not is_doc and is_xls and not is_ppt:
        return DOCTYPE_EXCEL
    if not is_doc and not is_xls and is_ppt:
        return DOCTYPE_POWERPOINT
    if not is_doc and not is_xls and not is_ppt:
        return DOCTYPE_NONE
    logger.warning('Encountered contradictory content types')
    return DOCTYPE_MIXED


def is_ooxml(filename):
    """ Determine whether given file is an ooxml file; tries get_type """
    try:
        doctype = get_type(filename)
    except BadOOXML:
        return False
    except IOError:   # one of the required files is not present
        return False
    if doctype == DOCTYPE_NONE:
        return False
    return True


###############################################################################
# HELPER CLASSES
###############################################################################


class ZipSubFile(object):
    """ A file-like object like ZipFile.open returns them, with size and seek()

    ZipFile.open() gives file handles that can be read but not seek()ed since
    the file is being decompressed in the background. This class implements a
    reset() function (close and re-open stream) and a seek() that uses it.
    --> can be used as argument to olefile.OleFileIO and olefile.isOleFile()

    Can be used as a context manager::

        with zipfile.ZipFile('file.zip') as zipper:
            # replaces with zipper.open(subfile) as handle:
            with ZipSubFile(zipper, 'subfile') as handle:
                print('subfile in file.zip has size {0}, starts with {1}'
                      .format(handle.size, handle.read(20)))
                handle.reset()

    Attributes always present:
    container: the containing zip file
    name: name of file within zip file
    mode: open-mode, 'r' per default
    size: size of the stream (constructor arg or taken from ZipFile.getinfo)
    closed: True if there was an open() but no close() since then

    Attributes only not-None after open() and before close():
    handle: direct handle to subfile stream, created by ZipFile.open()
    pos: current position within stream (can deviate from actual position in
         self.handle if we fake jump to end)

    See also (and maybe could some day merge with):
    ppt_record_parser.IterStream; also: oleobj.FakeFile
    """
    CHUNK_SIZE = 4096

    def __init__(self, container, filename, mode='r', size=None):
        """ remember all necessary vars but do not open yet """
        self.container = container
        self.name = filename
        if size is None:
            self.size = container.getinfo(filename).file_size
            logger.debug('zip stream has size {0}'.format(self.size))
        else:
            self.size = size
        if 'w' in mode.lower():
            raise ValueError('Can only read, mode "{0}" not allowed'
                             .format(mode))
        self.mode = mode
        self.handle = None
        self.pos = None
        self.closed = True

    def readable(self):
        return True

    def writable(self):
        return False

    def seekable(self):
        return True

    def open(self):
        """ open subfile for reading; open mode given to constructor before """
        if self.handle is not None:
            raise IOError('re-opening file not supported!')
        self.handle = self.container.open(self.name, self.mode)
        self.pos = 0
        self.closed = False
        # print('ZipSubFile: opened; size={}'.format(self.size))
        return self

    def write(self, *args, **kwargs):
        """ write is not allowed """
        raise IOError('writing not implemented')

    def read(self, size=-1):
        """
        read given number of bytes (or all data) from stream

        returns bytes (i.e. str in python2, bytes in python3)
        """
        if self.handle is None:
            raise IOError('read on closed handle')
        if self.pos >= self.size:
            # print('ZipSubFile: read fake at end')
            return b''   # fake being at the end, even if we are not
        data = self.handle.read(size)
        self.pos += len(data)
        # print('ZipSubFile: read {} bytes, pos now {}'.format(size, self.pos))
        return data

    def seek(self, pos, offset=io.SEEK_SET):
        """ re-position point so read() will continue elsewhere """
        # calc target position from self.pos, pos and offset
        if offset == io.SEEK_SET:
            new_pos = pos
        elif offset == io.SEEK_CUR:
            new_pos = self.pos + pos
        elif offset == io.SEEK_END:
            new_pos = self.size + pos
        else:
            raise ValueError("invalid offset {0}, need SEEK_* constant"
                             .format(offset))

        # now get to that position, doing reads and resets as necessary
        if new_pos < 0:
            # print('ZipSubFile: Error: seek to {}'.format(new_pos))
            raise IOError('Seek beyond start of file not allowed')
        elif new_pos == self.pos:
            # print('ZipSubFile: nothing to do')
            pass
        elif new_pos == 0:
            # print('ZipSubFile: seek to start')
            self.reset()
        elif new_pos < self.pos:
            # print('ZipSubFile: seek back')
            self.reset()
            self._seek_skip(new_pos)             # --> read --> update self.pos
        elif new_pos < self.size:
            # print('ZipSubFile: seek forward')
            self._seek_skip(new_pos - self.pos)  # --> read --> update self.pos
        else:   # new_pos >= self.size
            # print('ZipSubFile: seek to end')
            self.pos = new_pos    # fake being at the end; remember pos >= size

    def _seek_skip(self, to_skip):
        """ helper for seek: skip forward by given amount using read() """
        # print('ZipSubFile: seek by skipping {} bytes starting at {}'
        #       .format(self.pos, to_skip))
        n_chunks, leftover = divmod(to_skip, self.CHUNK_SIZE)
        for _ in range(n_chunks):
            self.read(self.CHUNK_SIZE)    # just read and discard
        self.read(leftover)
        # print('ZipSubFile: seek by skipping done, pos now {}'
        #       .format(self.pos))

    def tell(self):
        """ inform about position of next read """
        # print('ZipSubFile: tell-ing we are at {}'.format(self.pos))
        return self.pos

    def reset(self):
        """ close and re-open """
        # print('ZipSubFile: resetting')
        self.close()
        self.open()

    def close(self):
        """ close file """
        # print('ZipSubFile: closing')
        if self.handle is not None:
            self.handle.close()
        self.pos = None
        self.handle = None
        self.closed = True

    def __enter__(self):
        """ start of context manager; opens the file """
        # print('ZipSubFile: entering context')
        self.open()
        return self

    def __exit__(self, *args, **kwargs):
        """ end of context manager; closes the file """
        # print('ZipSubFile: exiting context')
        self.close()

    def __str__(self):
        """ creates a nice textual representation for this object """
        if self.handle is None:
            status = 'closed'
        elif self.pos == 0:
            status = 'open, at start'
        elif self.pos >= self.size:
            status = 'open, at end'
        else:
            status = 'open, at pos {0}'.format(self.pos)

        return '[ZipSubFile {0} (size {1}, mode {2}, {3})]' \
               .format(self.name, self.size, self.mode, status)


class BadOOXML(ValueError):
    """ exception thrown if file is not an office XML file """

    def __init__(self, filename, more_info=None):
        """ create exception, remember filename and more_info """
        super(BadOOXML, self).__init__(
            '{0} is not an Office XML file{1}'
            .format(filename, ': ' + more_info if more_info else ''))
        self.filename = filename
        self.more_info = more_info


###############################################################################
# PARSING
###############################################################################


class XmlParser(object):
    """ parser for OOXML files

    handles two different types of files: "regular" OOXML files are zip
    archives that contain xml data and possibly other files in binary format.
    In Office 2003, Microsoft introduced another xml-based format, which uses
    a single xml file as data source. The content of these types is also
    different. Method :py:meth:`is_single_xml` tells them apart.
    """

    def __init__(self, filename):
        self.filename = filename
        self.did_iter_all = False
        self.subfiles_no_xml = set()
        self._is_single_xml = None

    def is_single_xml(self):
        """ determine whether this is "regular" ooxml or a single xml file

        Raises a BadOOXML if this is neither one or the other
        """
        if self._is_single_xml is not None:
            return self._is_single_xml

        if is_zipfile(self.filename):
            self._is_single_xml = False
            return False

        # find prog id in xml prolog
        match = None
        with uopen(self.filename, 'r') as handle:
            match = re.search(OFFICE_XML_PROGID_REGEX, handle.read(1024))
        if match:
            self._is_single_xml = True
            return True
        raise BadOOXML(self.filename, 'is no zip and has no prog_id')

    def iter_files(self, args=None):
        """
        Find files in zip or just give single xml file

        yields pairs (subfile-name, file-handle) where file-handle is an open
        file-like object. (Do not care too much about encoding here, the xml
        parser reads the encoding from the first lines in the file.)
        """
        if self.is_single_xml():
            if args:
                raise BadOOXML(self.filename, 'xml has no subfiles')
            # do not use uopen, xml parser determines encoding on its own
            with open(self.filename, 'rb') as handle:
                yield None, handle   # the subfile=None is needed in iter_xml
            self.did_iter_all = True
        else:
            zipper = None
            subfiles = None
            try:
                zipper = ZipFile(self.filename)
                if not args:
                    subfiles = zipper.namelist()
                elif isstr(args):
                    subfiles = [args, ]
                else:
                    # make a copy in case original args are modified
                    # Not sure whether this really is needed...
                    subfiles = tuple(arg for arg in args)

                for subfile in subfiles:
                    with zipper.open(subfile, 'r') as handle:
                        yield subfile, handle
                if not args:
                    self.did_iter_all = True
            except KeyError as orig_err:
                # Note: do not change text of this message without adjusting
                #       conditions in except handlers
                raise BadOOXML(self.filename,
                               'invalid subfile: ' + str(orig_err))
            except BadZipfile:
                raise BadOOXML(self.filename, 'not in zip format')
            finally:
                if zipper:
                    zipper.close()

    def iter_xml(self, subfiles=None, need_children=False, tags=None):
        """ Iterate xml contents of document

        If given subfile name[s] as optional arg[s], will only parse that
        subfile[s]

        yields 3-tuples (subfilename, element, depth) where depth indicates how
        deep in the hierarchy the element is located. Containers of element
        will come *after* the elements they contain (since they are only
        finished then).

        Subfiles that are not xml (e.g. OLE or image files) are remembered
        internally and can be retrieved using iter_non_xml().

        The argument need_children is set to False per default. If you need to
        access an element's children, set it to True. Note, however, that
        leaving it at False should save a lot of memory. Otherwise, the parser
        has to keep every single element in memory since the last element
        returned is the root which has the rest of the document as children.
        c.f. http://www.ibm.com/developerworks/xml/library/x-hiperfparse/

        Argument tags restricts output to tags with names from that list (or
        equal to that string). Children are preserved for these.
        """
        if tags is None:
            want_tags = []
        elif isstr(tags):
            want_tags = [tags, ]
            logger.debug('looking for tags: {0}'.format(tags))
        else:
            want_tags = tags
            logger.debug('looking for tags: {0}'.format(tags))

        for subfile, handle in self.iter_files(subfiles):
            events = ('start', 'end')
            depth = 0
            inside_tags = []
            try:
                for event, elem in ET.iterparse(handle, events):
                    if elem is None:
                        continue
                    if event == 'start':
                        if elem.tag in want_tags:
                            logger.debug('remember start of tag {0} at {1}'
                                         .format(elem.tag, depth))
                            inside_tags.append((elem.tag, depth))
                        depth += 1
                        continue
                    assert(event == 'end')
                    depth -= 1
                    assert(depth >= 0)

                    is_wanted = elem.tag in want_tags
                    if is_wanted:
                        curr_tag = (elem.tag, depth)
                        try:
                            if inside_tags[-1] == curr_tag:
                                inside_tags.pop()
                            else:
                                logger.error('found end for wanted tag {0} '
                                             'but last start tag {1} does not'
                                             ' match'.format(curr_tag,
                                                             inside_tags[-1]))
                                # try to recover: close all deeper tags
                                while inside_tags and \
                                        inside_tags[-1][1] >= depth:
                                    logger.debug('recover: pop {0}'
                                                 .format(inside_tags[-1]))
                                    inside_tags.pop()
                        except IndexError:    # no inside_tag[-1]
                            logger.error('found end of {0} at depth {1} but '
                                         'no start event')
                    # yield element
                    if is_wanted or not want_tags:
                        yield subfile, elem, depth

                    # save memory: clear elem so parser memorizes less
                    if not need_children and not inside_tags:
                        elem.clear()
                        # cannot do this since we might be using py-builtin xml
                        # while elem.getprevious() is not None:
                        #     del elem.getparent()[0]
            except ET.ParseError as err:
                self.subfiles_no_xml.add(subfile)
                if subfile is None:    # this is no zip subfile but single xml
                    raise BadOOXML(self.filename, 'content is not valid XML')
                elif subfile.endswith('.xml'):
                    log = logger.warning
                else:
                    log = logger.debug
                log('  xml-parsing for {0} failed ({1}). '
                    .format(subfile, err) +
                    'Run iter_non_xml to investigate.')
            assert(depth == 0)

    def get_content_types(self):
        """ retrieve subfile infos from [Content_Types].xml subfile

        returns (files, defaults) where
        - files is a dict that maps file-name --> content-type
        - defaults is a dict that maps extension --> content-type

        No guarantees on accuracy of these content types!
        """
        if self.is_single_xml():
            return {}, {}

        defaults = []
        files = []
        try:
            for _, elem, _ in self.iter_xml(FILE_CONTENT_TYPES):
                if elem.tag.endswith('Default'):
                    extension = elem.attrib['Extension']
                    if extension.startswith('.'):
                        extension = extension[1:]
                    defaults.append((extension, elem.attrib['ContentType']))
                    logger.debug('found content type for extension {0[0]}: '
                                 '{0[1]}'.format(defaults[-1]))
                elif elem.tag.endswith('Override'):
                    subfile = elem.attrib['PartName']
                    if subfile.startswith('/'):
                        subfile = subfile[1:]
                    files.append((subfile, elem.attrib['ContentType']))
                    logger.debug('found content type for subfile {0[0]}: '
                                 '{0[1]}'.format(files[-1]))
        except BadOOXML as oo_err:
            if oo_err.more_info.startswith('invalid subfile') and \
                    FILE_CONTENT_TYPES in oo_err.more_info:
                # no FILE_CONTENT_TYPES in zip, so probably no ms office xml.
                # Maybe OpenDocument format? In any case, try to analyze.
                pass
            else:
                raise
        return dict(files), dict(defaults)

    def iter_non_xml(self):
        """ retrieve subfiles that were found by iter_xml to be non-xml

        also looks for content type info in the [Content_Types].xml subfile.

        yields 3-tuples (filename, content_type, file_handle) where
        content_type is based on filename or default for extension or is None,
        and file_handle is a ZipSubFile. Caller does not have to care about
        closing handle, will be closed even in error condition.

        To handle binary parts of an xlsb file, use xls_parser.parse_xlsb_part
        """
        if not self.did_iter_all:
            logger.warning('Did not iterate through complete file. '
                           'Should run iter_xml() without args, first.')
        if not self.subfiles_no_xml:
            return

        # case of single xml files (office 2003+)
        if self.is_single_xml():
            return

        content_types, content_defaults = self.get_content_types()

        with ZipFile(self.filename) as zipper:
            for subfile in self.subfiles_no_xml:
                if subfile.startswith('/'):
                    subfile = subfile[1:]
                content_type = None
                if subfile in content_types:
                    content_type = content_types[subfile]
                else:
                    extension = splitext(subfile)[1]
                    if extension.startswith('.'):
                        extension = extension[1:]   # remove the '.'
                    if extension in content_defaults:
                        content_type = content_defaults[extension]
                with ZipSubFile(zipper, subfile) as handle:
                    yield subfile, content_type, handle


###############################################################################
# READ-ONLY EVIDENCE MAPPING
###############################################################################

#: local name of relationship elements (namespace may vary between producers)
RELATIONSHIP_LOCAL_NAME = 'Relationship'
OOXML_RELATIONSHIP_TAG = \
    '{http://schemas.openxmlformats.org/package/2006/relationships}Relationship'

#: relationship types pointing at embedded objects rather than package
#: structure (worksheets, styles, themes, printer settings, ...).  Keep this
#: list explicit so similar-looking parts (chartStyle, vmlDrawing, ...) are
#: not mistaken for separate evidence objects.
OBJECT_RELATIONSHIP_TYPES = frozenset((
    'chart', 'chartex', 'embeddedchart', 'chartobject',
    'oleobject', 'package', 'embeddedobject',
    'object', 'control', 'activexcontrol', 'activex',
    'image', 'video', 'audio', 'media',
))

MEDIA_RELATIONSHIP_TYPES = frozenset(('image', 'video', 'audio', 'media'))

#: auxiliary chart parts that live under the chart directory but are not
#: separate evidence objects
CHART_AUX_RELATIONSHIP_TYPES = frozenset((
    'chartstyle', 'chartcolorstyle', 'chartcolors', 'chartusershapes',
))


class _AttributeDict(dict):
    """Read-only-ish convenience wrapper: keys are also attributes.

    The mapping remains a plain ``dict`` for JSON serialization and for code
    that expects the historical dict API.  Attribute access avoids forcing
    callers to depend on an implementation-specific namedtuple.
    """

    def __getattr__(self, name):
        try:
            return self[name]
        except KeyError:
            raise AttributeError(name)

    def __setattr__(self, name, value):
        self[name] = value

    def to_dict(self):
        """Return a plain dict copy (nested values remain dict subclasses)."""
        return dict(self)

    as_dict = to_dict


class EvidenceReference(_AttributeDict):
    """One relationship that points at an embedded object part."""

    pass


class EvidenceList(list):
    """List that also supports lookup by object id/part/digest.

    Keeping list semantics preserves JSON output and iteration order, while
    ``mapping.objects['xl/charts/chart1.xml']`` works like a mapping lookup.
    """

    KEY_FIELDS = ('id', 'object_id', 'part', 'part_name', 'path',
                  'sha256', 'digest', 'summary')

    def __getitem__(self, index):
        if isstr(index):
            for item in self:
                for field in self.KEY_FIELDS:
                    if isinstance(item, dict) and item.get(field) == index:
                        return item
            raise KeyError(index)
        return list.__getitem__(self, index)

    def get(self, index, default=None):
        """Dict-compatible getter for lookup by object id/part/digest."""
        try:
            return self[index]
        except KeyError:
            return default

    def keys(self):
        """Return object ids; convenient for mapping-style callers."""
        return [item.get('id') for item in self]

    def values(self):
        """Return the object records."""
        return list(self)

    def items(self):
        """Return (object id, object record) pairs."""
        return [(item.get('id'), item) for item in self]

    def __contains__(self, item):
        if isstr(item):
            return self.get(item, None) is not None
        return list.__contains__(self, item)


class EvidenceObject(_AttributeDict):
    """Summary of one object part, including all references to it."""

    pass


class EvidenceMap(_AttributeDict):
    """Read-only map of object summaries and referencing parts.

    ``EvidenceMap(filename)`` parses the file immediately.  The result is a
    normal dict, so it can be serialized with ``json.dumps`` directly.  The
    object identity is the resolved part name inside the container, *not* the
    content digest: two parts containing identical bytes remain two objects.
    """

    def __init__(self, filename=None, data=None, container=None,
                 include_media=True):
        dict.__init__(self)
        if filename is not None or data is not None:
            self.update(_build_evidence_map(filename, data=data,
                                            container=container,
                                            include_media=include_media))

    def to_dict(self):
        """Return a plain, recursively converted dict copy."""
        def convert(value):
            if isinstance(value, dict):
                return dict((key, convert(item))
                            for key, item in value.items())
            if isinstance(value, (list, tuple)):
                return [convert(item) for item in value]
            return value
        return convert(self)

    def to_json(self, **kwargs):
        """Serialize the map; accepts the usual json.dumps keyword args."""
        import json
        return json.dumps(self.to_dict(), **kwargs)

    as_dict = to_dict
    as_json = to_json

    def write_json(self, path, **kwargs):
        """Write the JSON map to ``path`` (the source file is never touched)."""
        with open(path, 'w') as handle:
            handle.write(self.to_json(**kwargs))
            handle.write('\n')

    @classmethod
    def from_file(cls, filename, **kwargs):
        """Build a map from a file; named constructor for callers."""
        return cls(filename, **kwargs)


def _local_xml_name(tag):
    """Return the local part of a namespaced ElementTree tag."""
    if not tag:
        return ''
    return tag.rsplit('}', 1)[-1]


def _rels_source_part(rels_name):
    """Map ``.../_rels/name.rels`` to the part owning the relationships.

    ``_rels/.rels`` belongs to the package root and therefore has an empty
    source part.  Invalid or non-``.rels`` names return ``None``.
    """
    rels_name = rels_name.replace('\\', '/').lstrip('/')
    if not rels_name.lower().endswith('.rels'):
        return None
    dirname, base = posixpath.split(rels_name)
    source_base = base[:-5]           # strip '.rels'
    if dirname == '_rels' or dirname.endswith('/_rels'):
        source_dir = dirname[:-5].rstrip('/') if dirname != '_rels' else ''
        if source_base:
            return posixpath.join(source_dir, source_base) \
                if source_dir else source_base
        return source_dir
    # Be tolerant of producers that put relationship files outside _rels/.
    return posixpath.normpath(rels_name[:-5])


def _resolve_part_target(source_part, target):
    """Resolve an OPC relationship target to a part name.

    Targets are relative to the directory of the source part.  Absolute
    package targets start with ``/``.  Fragments and backslashes are tolerated.
    """
    if not target:
        return None
    target = target.strip().replace('\\', '/')
    if '#' in target:
        target = target.split('#', 1)[0]
    if target.startswith('/'):
        part = target[1:]
    else:
        part = posixpath.join(posixpath.dirname(source_part or ''), target)
    part = posixpath.normpath(part).lstrip('/')
    if part in ('', '.', '..'):
        return None
    return part


def _is_external_target(target, target_mode):
    """Treat explicit external mode and URI schemes as package-external."""
    if (target_mode or '').lower() == 'external':
        return True
    return bool(re.match(r'^[a-zA-Z][a-zA-Z0-9+.-]*:', target or ''))


def _iter_relationship_elements(data):
    """Yield Relationship elements from XML bytes, skipping invalid XML."""
    try:
        root = ET.fromstring(data)
    except Exception as exc:
        logger.warning('could not parse relationships XML: %s', exc)
        return
    for elem in root.iter():
        if _local_xml_name(elem.tag) == RELATIONSHIP_LOCAL_NAME:
            yield elem


def _read_content_types_from_zip(zipper):
    """Return (part overrides, extension defaults) from content types."""
    files = {}
    defaults = {}
    try:
        data = zipper.read(FILE_CONTENT_TYPES)
    except (KeyError, RuntimeError):
        return files, defaults
    try:
        root = ET.fromstring(data)
    except Exception as exc:
        logger.warning('could not parse %s: %s', FILE_CONTENT_TYPES, exc)
        return files, defaults
    for elem in root.iter():
        local = _local_xml_name(elem.tag)
        if local == 'Default':
            extension = elem.get('Extension')
            content_type = elem.get('ContentType')
            if extension and content_type:
                defaults[extension.lower().lstrip('.')] = content_type
        elif local == 'Override':
            part = elem.get('PartName')
            content_type = elem.get('ContentType')
            if part and content_type:
                files[part.lstrip('/')] = content_type
    return files, defaults


def _part_content_type(part, files, defaults):
    """Look up a part's content type from [Content_Types].xml."""
    if part in files:
        return files[part]
    extension = splitext(part)[1].lower().lstrip('.')
    return defaults.get(extension)


def _zip_name_lookup(names):
    """Build a case-insensitive lookup while retaining original names."""
    lookup = {}
    for name in names:
        lookup.setdefault(name.lower(), name)
    return lookup


def _resolve_zip_name(part, names_set, lookup):
    """Return the actual zip entry name for ``part``, or None."""
    if part in names_set:
        return part
    found = lookup.get(part.lower())
    if found is None:
        unquoted = unquote(part)
        if unquoted != part:
            if unquoted in names_set:
                return unquoted
            found = lookup.get(unquoted.lower())
    return found


def _hash_zip_part(zipper, name):
    """Read a zip part once and return (size, sha256, sha1, md5)."""
    hashers = {
        'sha256': hashlib.sha256(),
        'sha1': hashlib.sha1(),
        'md5': hashlib.md5(),
    }
    size = 0
    with zipper.open(name, 'r') as handle:
        while True:
            chunk = handle.read(65536)
            if not chunk:
                break
            size += len(chunk)
            for hasher in hashers.values():
                hasher.update(chunk)
    return size, dict((key, hasher.hexdigest())
                      for key, hasher in hashers.items())


def _is_object_relationship(rel_type, target_part, include_media=True):
    """Decide whether a relationship points at an embedded evidence object."""
    local = rel_type.rsplit('/', 1)[-1].lower() if rel_type else ''
    if local in OBJECT_RELATIONSHIP_TYPES:
        if not include_media and local in MEDIA_RELATIONSHIP_TYPES:
            return False
        return True
    if not target_part:
        return False
    path = '/' + target_part.replace('\\', '/').lower()
    if '/embeddings/' in path:
        return True
    if include_media and '/media/' in path:
        return True
    if '/charts/' in path and local not in CHART_AUX_RELATIONSHIP_TYPES:
        name = posixpath.basename(path)
        if name.startswith('chart'):
            return True
    return False


def _build_evidence_map(filename, data=None, container=None,
                        include_media=True):
    """Implementation behind build_evidence_map/EvidenceMap."""
    if filename is None and data is None:
        raise ValueError('need a filename or data')

    if data is None:
        zipper = ZipFile(filename, 'r')
        label = str(filename)
    else:
        zipper = ZipFile(io.BytesIO(data), 'r')
        label = str(filename) if filename is not None else \
            (str(container) if container is not None else '<memory>')

    container_label = str(container) if container is not None else label
    source_label = label
    if container_label != label:
        source_label = '%s!%s' % (container_label, label)

    try:
        names = zipper.namelist()
        names_set = set(names)
        lookup = _zip_name_lookup(names)
        content_files, content_defaults = _read_content_types_from_zip(zipper)

        references = EvidenceList()
        references_by_target = {}

        for rels_name in sorted(names):
            if not rels_name.lower().endswith('.rels'):
                continue
            source_part = _rels_source_part(rels_name)
            if source_part is None:
                continue
            try:
                rels_data = zipper.read(rels_name)
            except Exception as exc:
                logger.warning('could not read %s: %s', rels_name, exc)
                continue
            for elem in _iter_relationship_elements(rels_data):
                rel_id = elem.get('Id') or elem.get('id') or ''
                rel_type = elem.get('Type') or elem.get('type') or ''
                rel_type_name = rel_type.rsplit('/', 1)[-1] \
                    if rel_type else ''
                target = elem.get('Target') or elem.get('target') or ''
                target_mode = elem.get('TargetMode') or ''
                if _is_external_target(target, target_mode):
                    continue
                target_part = _resolve_part_target(source_part, target)
                if target_part is None or not _is_object_relationship(
                        rel_type, target_part, include_media=include_media):
                    continue
                actual_part = _resolve_zip_name(target_part, names_set, lookup)
                resolved = actual_part is not None
                if actual_part is None:
                    actual_part = target_part

                reference = EvidenceReference(
                    source_part=source_part,
                    source=source_part,
                    source_path=source_part,
                    part=source_part,
                    container_path=source_part,
                    source_container_path=(
                        '%s!%s' % (source_label, source_part)
                        if source_part else source_label),
                    relationship_id=rel_id,
                    id=rel_id,
                    Id=rel_id,
                    relationship_type=rel_type,
                    Type=rel_type,
                    relationship_type_uri=rel_type,
                    relationship_type_name=rel_type_name,
                    type=rel_type_name,
                    kind=rel_type_name.lower(),
                    target=target,
                    Target=target,
                    TargetMode='Internal',
                    target_part=actual_part,
                    target_path=actual_part,
                    target_container_path='%s!%s' % (source_label,
                                                      actual_part),
                    target_mode='Internal',
                    external=False,
                    is_external=False,
                    resolved=resolved,
                )
                references.append(reference)
                references_by_target.setdefault(actual_part, []).append(
                    reference)

        objects = EvidenceList()
        for part, refs in sorted(references_by_target.items(),
                                 key=lambda item: item[0]):
            resolved = part in names_set
            if resolved:
                content_type = _part_content_type(part, content_files,
                                                  content_defaults)
                try:
                    size, hashes = _hash_zip_part(zipper, part)
                except Exception as exc:
                    logger.warning('could not read object part %s: %s',
                                   part, exc)
                    size, hashes = None, {}
            else:
                content_type = _part_content_type(part, content_files,
                                                  content_defaults)
                size, hashes = None, {}

            sha256 = hashes.get('sha256')
            source_parts = sorted(set(ref.source_part for ref in refs))
            rel_type_names = sorted(set(
                ref.relationship_type_name for ref in refs
                if ref.relationship_type_name))
            object_type = rel_type_names[0] if len(rel_type_names) == 1 \
                else ('mixed' if rel_type_names else None)
            objects.append(EvidenceObject(
                id=part,
                object_id=part,
                part=part,
                part_name=part,
                path=part,
                object_path=part,
                container_part=part,
                container=container_label,
                container_path=part,
                full_path='%s!%s' % (source_label, part)
                if source_label else part,
                content_type=content_type,
                type=object_type,
                object_type=object_type,
                relationship_types=rel_type_names,
                size=size,
                sha256=sha256,
                sha1=hashes.get('sha1'),
                md5=hashes.get('md5'),
                digest=sha256,
                summary=sha256,
                hashes=hashes,
                references=refs,
                refs=refs,
                referenced_by=source_parts,
                reference_count=len(refs),
                ref_count=len(refs),
                referencing_part_count=len(source_parts),
                multi_referenced=len(refs) > 1,
                exists=resolved,
            ))

        referencing_parts = sorted(set(ref.source_part for ref in references))
        references_by_source = {}
        for ref in references:
            references_by_source.setdefault(ref.source_part, []).append(ref)
        digest_groups = {}
        for obj in objects:
            if obj.sha256:
                digest_groups.setdefault(obj.sha256, []).append(obj.id)
        result = EvidenceMap()
        result.update(dict(
            read_only=True,
            container=container_label,
            container_path=source_label,
            filename=label,
            outer_container=str(container) if container is not None else None,
            objects=objects,
            object_summaries=objects,
            object_map=dict((obj.id, obj) for obj in objects),
            objects_by_part=dict((obj.id, obj) for obj in objects),
            object_digests=dict((obj.id, obj.sha256) for obj in objects),
            digest_groups=digest_groups,
            references=references,
            refs=references,
            reference_records=references,
            reference_parts=references,
            references_by_object=dict(
                (obj.id, obj.references) for obj in objects),
            references_by_source=references_by_source,
            referencing_parts=referencing_parts,
            object_count=len(objects),
            objects_count=len(objects),
            reference_count=len(references),
            references_count=len(references),
            ref_count=len(references),
            referencing_part_count=len(referencing_parts),
        ))
        return result
    finally:
        zipper.close()


def build_evidence_map(filename, data=None, container=None,
                       include_media=True):
    """Build a read-only OOXML evidence map.

    The map separates one entry per embedded object part from the list of
    parts/relationships that reference it.  Object identity is the container
    part name, so multiple references to one part collapse to one object,
    while distinct parts with identical bytes remain distinct objects.

    ``filename`` is the report path.  ``data`` may be given instead of reading
    the file (e.g. for files inside another container), and ``container``
    optionally records that outer container.  No files are created or
    modified.
    """
    return _build_evidence_map(filename, data=data, container=container,
                               include_media=include_media)


def get_evidence_map(filename, data=None, container=None, include_media=True):
    """Alias for :func:`build_evidence_map`."""
    return build_evidence_map(filename, data=data, container=container,
                              include_media=include_media)


def evidence_map(filename, data=None, container=None, include_media=True):
    """Alias for :func:`build_evidence_map`."""
    return build_evidence_map(filename, data=data, container=container,
                              include_media=include_media)


def map_evidence(filename, data=None, container=None, include_media=True):
    """Alias for :func:`build_evidence_map`."""
    return build_evidence_map(filename, data=data, container=container,
                              include_media=include_media)


def iter_relationships(filename, data=None):
    """Yield all OOXML relationships, including non-object relationships.

    This is useful for callers that need the raw relationship graph.  Object
    selection and reference aggregation are provided by
    :func:`build_evidence_map`.
    """
    if data is None:
        zipper = ZipFile(filename, 'r')
        label = str(filename)
    else:
        zipper = ZipFile(io.BytesIO(data), 'r')
        label = str(filename) if filename is not None else '<memory>'
    try:
        names = zipper.namelist()
        names_set = set(names)
        lookup = _zip_name_lookup(names)
        for rels_name in sorted(names):
            if not rels_name.lower().endswith('.rels'):
                continue
            source_part = _rels_source_part(rels_name)
            if source_part is None:
                continue
            try:
                rels_data = zipper.read(rels_name)
            except Exception as exc:
                logger.warning('could not read %s: %s', rels_name, exc)
                continue
            for elem in _iter_relationship_elements(rels_data):
                rel_id = elem.get('Id') or elem.get('id') or ''
                rel_type = elem.get('Type') or elem.get('type') or ''
                rel_type_name = rel_type.rsplit('/', 1)[-1] \
                    if rel_type else ''
                target = elem.get('Target') or elem.get('target') or ''
                target_mode = elem.get('TargetMode') or ''
                external = _is_external_target(target, target_mode)
                target_part = None if external else _resolve_part_target(
                    source_part, target)
                actual_part = target_part
                resolved = False
                if target_part is not None:
                    actual_part = _resolve_zip_name(target_part, names_set,
                                                    lookup)
                    resolved = actual_part is not None
                    if actual_part is None:
                        actual_part = target_part
                yield EvidenceReference(
                    source_part=source_part,
                    source=source_part,
                    source_path=source_part,
                    part=source_part,
                    container_path=source_part,
                    source_container_path=(
                        '%s!%s' % (label, source_part)
                        if source_part else label),
                    relationship_id=rel_id,
                    id=rel_id,
                    Id=rel_id,
                    relationship_type=rel_type,
                    Type=rel_type,
                    relationship_type_uri=rel_type,
                    relationship_type_name=rel_type_name,
                    type=rel_type_name,
                    kind=rel_type_name.lower(),
                    target=target,
                    Target=target,
                    TargetMode='External' if external else 'Internal',
                    target_part=actual_part,
                    target_path=actual_part,
                    target_container_path=(
                        '%s!%s' % (label, actual_part)
                        if actual_part else None),
                    target_mode='External' if external else 'Internal',
                    external=external,
                    is_external=external,
                    resolved=resolved,
                )
    finally:
        zipper.close()


def test():
    """
    Test xml parsing; called when running this file as a script.

    Prints every element found in input file (to be given as command line arg).
    """
    log_helper.enable_logging(False, 'debug')
    if len(sys.argv) != 2:
        print(u'To test this code, give me a single file as arg')
        return 2

    # test get_type
    print('Detected type: ' + get_type(sys.argv[1]))

    # test complete parsing
    parser = XmlParser(sys.argv[1])
    for subfile, elem, depth in parser.iter_xml():
        if depth < 4:
            print(u'{0} {1}{2}'.format(subfile, '  ' * depth, debug_str(elem)))
    for index, (subfile, content_type, _) in enumerate(parser.iter_non_xml()):
        print(u'Non-XML subfile: {0} of type {1}'
              .format(subfile, content_type or u'unknown'))
        if index > 100:
            print(u'...')
            break

    log_helper.end_logging()

    return 0


if __name__ == '__main__':
    sys.exit(test())
