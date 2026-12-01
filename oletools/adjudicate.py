#!/usr/bin/env python
"""
adjudicate.py

Offline adjudication of Office evidence that may contain more than one
container format, either side-by-side (a polyglot) or nested (an OLE object
inside an OOXML/ZIP package, a package inside OLE, ...).

The regular :mod:`oletools.ftguess` API intentionally returns one best file
type.  That is useful for a quick guess, but it loses information when one
artifact carries evidence for several interpretations.  This module keeps
every independently supported candidate and records:

* the exact evidence scope (source, container path, offset and length),
* the verification entry(s) that actually accepted the candidate, and
* required material that was not found.

The functions are read-only and never consult the network or the current
machine environment, so the same bytes produce the same verdict everywhere.
"""

from __future__ import print_function

import io
import json
import os
import re
import zipfile
import base64

import olefile

from oletools import ftguess

try:
    import lxml.etree as ET
except ImportError:                    # pragma: no cover - fallback path
    import xml.etree.ElementTree as ET


__version__ = '0.1'


#: stop following nested containers after this many levels
MAX_NESTING_DEPTH = 3
#: do not decompress a nested member larger than this (bytes)
MAX_NESTED_SIZE = 32 * 1024 * 1024

OLE_MAGIC = olefile.MAGIC
ZIP_LOCAL_MAGIC = b'PK\x03\x04'
ZIP_EOCD_MAGIC = b'PK\x05\x06'

RTF_PREFIX = b'{\\rt'
ONENOTE_MAGIC = b'\xE4\x52\x5C\x7B\x8C\xD8\xA7\x4D\xAE\xB1\x53\x78\xD0\x29\x96\xD3'
PNG_MAGIC = b'\x89\x50\x4E\x47\x0D\x0A\x1A\x0A'

MSO_APPLICATION_RE = re.compile(
    br'<\?mso-application\s+progid="([^"]+)"\s*\?>', re.IGNORECASE)
WORD_XML_PROG_ID = 'Word.Document'
EXCEL_XML_PROG_ID = 'Excel.Sheet'


class EvidenceScope(object):
    """Where a candidate was observed.

    ``path`` is empty for the top-level artifact and is slash separated for
    members/streams found inside a container.  ``offset`` and ``length`` are
    relative to that path, not necessarily to the whole file.  ``marker_offset``
    is the location of the signature that triggered detection when it is known
    (for example the ZIP end-of-central-directory record).
    """

    def __init__(self, source=None, path=None, offset=0, length=None,
                 layer=0, marker_offset=None, parent_path=None):
        self.source = source
        self.path = path or None
        self.offset = offset
        self.length = length
        self.layer = layer
        self.marker_offset = marker_offset
        self.parent_path = parent_path

    @property
    def is_nested(self):
        return self.layer > 0 or bool(self.path)

    @property
    def end(self):
        if self.offset is None or self.length is None:
            return None
        return self.offset + self.length

    def as_dict(self):
        return {
            'source': self.source,
            'path': self.path,
            'parent_path': self.parent_path,
            'offset': self.offset,
            'length': self.length,
            'end': self.end,
            'marker_offset': self.marker_offset,
            'layer': self.layer,
        }

    def __repr__(self):
        return ('EvidenceScope(source={0!r}, path={1!r}, offset={2!r}, '
                'length={3!r}, layer={4!r})'
                .format(self.source, self.path, self.offset, self.length,
                        self.layer))


class EvidenceCandidate(object):
    """One supported interpretation of the evidence.

    ``confirmed`` means that all material required for *that interpretation*
    was found and could be verified.  A candidate may remain in the report
    with ``confirmed=False`` and a non-empty ``missing_materials`` list: this
    is how a parser records a partial format claim without silently treating
    it as a different format.
    """

    def __init__(self, container=None, filetype=None, application=None,
                 name=None, layer=0, confirmed=True, scope=None,
                 verification=None, missing_materials=None, details=None,
                 ftype=None, specificity=0):
        if ftype is not None:
            container = container if container is not None else ftype.container
            filetype = filetype if filetype is not None else ftype.filetype
            application = application if application is not None else ftype.application
            name = name if name is not None else ftype.name
        self.container = container
        self.filetype = filetype
        self.application = application
        self.name = name or filetype or container
        self.layer = layer
        self.confirmed = bool(confirmed)
        self.scope = scope if scope is not None else EvidenceScope(layer=layer)
        if isinstance(verification, (tuple, list)):
            self.verification_steps = tuple(verification)
            self.verification_entry = ' -> '.join(
                str(step) for step in verification)
        else:
            self.verification_steps = (verification,) if verification else ()
            self.verification_entry = verification or ''
        self.missing_materials = tuple(missing_materials or ())
        self.details = dict(details or {})
        self.ftype = ftype
        self.specificity = specificity

    # convenient aliases used by callers that speak about evidence rather
    # than about ftguess types
    @property
    def evidence_scope(self):
        return self.scope

    @property
    def evidence(self):
        return self.scope

    @property
    def verification(self):
        return self.verification_entry

    @property
    def missing(self):
        return self.missing_materials

    @property
    def depth(self):
        return self.layer

    @property
    def is_confirmed(self):
        return self.confirmed

    @property
    def type(self):
        return self.filetype

    def as_dict(self):
        return {
            'container': self.container,
            'filetype': self.filetype,
            'application': self.application,
            'name': self.name,
            'layer': self.layer,
            'depth': self.layer,
            'confirmed': self.confirmed,
            'evidence_scope': self.scope.as_dict(),
            'evidence': self.scope.as_dict(),
            'scope': self.scope.as_dict(),
            'verification_entry': self.verification_entry,
            'verification': self.verification_entry,
            'verification_steps': list(self.verification_steps),
            'missing_materials': list(self.missing_materials),
            'missing': list(self.missing_materials),
            'details': self.details,
        }

    def __repr__(self):
        return ('EvidenceCandidate(filetype={0!r}, layer={1!r}, '
                'confirmed={2!r}, path={3!r})'
                .format(self.filetype, self.layer, self.confirmed,
                        self.scope.path))


#: shorter alias for callers that do not need the Evidence prefix
Candidate = EvidenceCandidate


class EvidenceReport(object):
    """Ordered result of an offline adjudication."""

    def __init__(self, source=None, size=0, candidates=None, reports=None):
        self.source = source
        self.size = size
        self.candidates = list(candidates or ())
        self.reports = list(reports or ())

    @property
    def confirmed(self):
        return [candidate for candidate in self.candidates
                if candidate.confirmed]

    @property
    def verdicts(self):
        return self.candidates

    @property
    def evidence(self):
        return self.candidates

    @property
    def outer(self):
        return self.at_layer(0)

    @property
    def inner(self):
        return [candidate for candidate in self.candidates
                if candidate.layer > 0]

    def at_layer(self, layer):
        return [candidate for candidate in self.candidates
                if candidate.layer == layer]

    def by_layer(self):
        result = {}
        for candidate in self.candidates:
            result.setdefault(candidate.layer, []).append(candidate)
        return result

    @property
    def layers(self):
        return self.by_layer()

    @property
    def containers(self):
        """Best confirmed interpretation for each confirmed layer.

        A generic container candidate is kept in :attr:`candidates`; this
        convenience view selects the most specific one per layer.
        """
        groups = {}
        for candidate in self.candidates:
            key = (candidate.scope.source, candidate.layer)
            groups.setdefault(key, []).append(candidate)
        result = []
        for key in sorted(groups, key=lambda item: (item[1], str(item[0]))):
            confirmed = [candidate for candidate in groups[key]
                         if candidate.confirmed]
            if not confirmed:
                continue
            result.append(max(confirmed,
                              key=lambda candidate: candidate.specificity))
        return result

    def by_source(self):
        result = {}
        for candidate in self.candidates:
            result.setdefault(candidate.scope.source, []).append(candidate)
        return result

    def find(self, container=None, filetype=None, path=None, layer=None,
             confirmed=None):
        result = []
        for candidate in self.candidates:
            if container is not None and candidate.container != container:
                continue
            if filetype is not None and candidate.filetype != filetype:
                continue
            if path is not None and candidate.scope.path != path:
                continue
            if layer is not None and candidate.layer != layer:
                continue
            if confirmed is not None and candidate.confirmed != confirmed:
                continue
            result.append(candidate)
        return result

    def get(self, *args, **kwargs):
        """Return the first matching candidate, or None."""
        found = self.find(*args, **kwargs)
        return found[0] if found else None

    def has(self, *args, **kwargs):
        return bool(self.find(*args, **kwargs))

    def to_dict(self):
        result = {
            'source': self.source,
            'size': self.size,
            'candidate_count': len(self.candidates),
            'confirmed_count': len(self.confirmed),
            'candidates': [candidate.as_dict()
                           for candidate in self.candidates],
            'outer': [candidate.as_dict() for candidate in self.outer],
            'inner': [candidate.as_dict() for candidate in self.inner],
            'layers': dict((str(layer), [candidate.as_dict()
                                         for candidate in candidates])
                           for layer, candidates in self.by_layer().items()),
        }
        if self.reports:
            result['reports'] = [report.to_dict() for report in self.reports]
        return result

    def to_json(self, **kwargs):
        kwargs.setdefault('indent', 2)
        kwargs.setdefault('sort_keys', True)
        return json.dumps(self.to_dict(), **kwargs)

    def format_text(self):
        lines = []
        label = self.source if self.source else '<memory>'
        lines.append('Evidence adjudication for {0} ({1} bytes)'.format(
            label, self.size))
        if not self.candidates:
            lines.append('  no supported candidate')
            return '\n'.join(lines)
        for candidate in self.candidates:
            status = 'CONFIRMED' if candidate.confirmed else 'UNCONFIRMED'
            source_label = ''
            if self.reports:
                source_label = ' [{0}]'.format(candidate.scope.source)
            lines.append('  [layer {0}]{1} {2}  {3} / {4}'.format(
                candidate.layer, source_label, status, candidate.container,
                candidate.filetype))
            scope = candidate.scope
            if scope.path:
                location = '{0} offset={1} length={2}'.format(
                    scope.path, scope.offset, scope.length)
            else:
                location = 'bytes {0}..{1}'.format(scope.offset, scope.end)
                if scope.marker_offset is not None:
                    location += ' marker={0}'.format(scope.marker_offset)
            lines.append('      evidence: {0}'.format(location))
            lines.append('      verified by: {0}'.format(
                candidate.verification_entry or 'unknown'))
            if candidate.missing_materials:
                lines.append('      missing: {0}'.format(
                    ', '.join(candidate.missing_materials)))
        return '\n'.join(lines)

    def __str__(self):
        return self.format_text()

    def __iter__(self):
        return iter(self.candidates)

    def __len__(self):
        return len(self.candidates)


def _add_candidate(report, candidate, seen):
    key = (candidate.layer, candidate.container, candidate.filetype,
           candidate.scope.path)
    if key in seen:
        return candidate
    seen.add(key)
    report.candidates.append(candidate)
    return candidate


def _scope_for(source, layer, path=None, length=None, marker_offset=None,
               parent_path=None, offset=0):
    return EvidenceScope(source=source, path=path, offset=offset,
                         length=length,
                         layer=layer, marker_offset=marker_offset,
                         parent_path=parent_path)


def _make_candidate(ftype, layer, scope, verification, confirmed=True,
                    missing=None, details=None, specificity=0,
                    container=None, filetype=None, application=None,
                    name=None):
    return EvidenceCandidate(
        ftype=ftype, container=container, filetype=filetype,
        application=application, name=name, layer=layer, confirmed=confirmed,
        scope=scope, verification=verification,
        missing_materials=missing, details=details,
        specificity=specificity)


def _detect_ole(data, report, source, layer, path=None, prefix=(),
                parent_path=None, depth=0, seen=None):
    """Detect and, if possible, open an OLE/CFB container."""
    seen = seen if seen is not None else set()
    padded = data
    if len(padded) < 1536:
        padded = padded + (b'\x00' * (1536 - len(padded)))
    if not olefile.isOleFile(padded):
        return None

    verification = tuple(prefix) + ('olefile.isOleFile',)
    scope = _scope_for(source, layer, path=path, length=len(data),
                       parent_path=parent_path)
    try:
        ole = olefile.OleFileIO(data)
    except Exception as exc:
        candidate = _make_candidate(
            ftguess.FType_Generic_OLE, layer, scope,
            verification + ('olefile.OleFileIO',), confirmed=False,
            missing=('valid OLE directory/FAT',),
            details={'error': str(exc)}, specificity=0)
        return _add_candidate(report, candidate, seen)

    try:
        try:
            root_clsid = ole.root.clsid
            root_name = ole.root.name
        except Exception:
            root_clsid = None
            root_name = None
        ftype = ftguess.clsid_ftypes.get(root_clsid,
                                         ftguess.FType_Generic_OLE)
        try:
            stream_paths = ole.listdir(streams=True, storages=False)
        except Exception:
            stream_paths = []
        details = {
            'root_name': root_name,
            'root_clsid': root_clsid,
            'root_clsid_name': ftguess.clsid.KNOWN_CLSIDS.get(root_clsid),
            'stream_count': len(stream_paths),
        }
        specificity = 1 if ftype is not ftguess.FType_Generic_OLE else 0
        candidate = _make_candidate(
            ftype, layer, scope,
            verification + ('olefile.OleFileIO',),
            confirmed=True, details=details, specificity=specificity)
        _add_candidate(report, candidate, seen)

        if depth >= MAX_NESTING_DEPTH:
            return candidate

        # Walk streams for nested OLE/ZIP payloads.  This is deliberately
        # limited to signatures at offset 0; packed OLE packages are handled
        # separately below so arbitrary bytes are never guessed as a format.
        for path_parts in stream_paths:
            stream_path = '/'.join(path_parts)
            try:
                stream = ole.openstream(path_parts)
                size = stream.size
                head = stream.read(len(OLE_MAGIC))
                stream.seek(0)
                if head == OLE_MAGIC or head.startswith(ZIP_LOCAL_MAGIC):
                    if size > MAX_NESTED_SIZE:
                        _add_candidate(report, _make_candidate(
                            ftguess.FType_Generic_OLE if head == OLE_MAGIC
                            else ftguess.FType_Generic_Zip,
                            layer + 1,
                            _scope_for(source, layer + 1, path=stream_path,
                                       length=size, parent_path=path),
                            tuple(prefix) + ('olefile.OleFileIO -> '
                                             'OleStream.read',),
                            confirmed=False,
                            missing=('complete nested member (too large)',),
                            details={'member_size': size}), seen)
                        continue
                    nested = stream.read()
                    _detect_blob(nested, report, source, layer + 1,
                                 path=stream_path,
                                 prefix=tuple(prefix) + (
                                     'olefile.OleFileIO -> OleStream.read',),
                                 parent_path=path, depth=depth + 1,
                                 seen=seen)
                elif path_parts[-1].lower() in ('\x01ole10native', 'package'):
                    # OLE Package payload: use oleobj's own parser so the
                    # embedded file is checked, not the package wrapper.
                    from oletools import oleobj
                    stream.seek(0)
                    try:
                        package = oleobj.OleNativeStream(
                            stream, package=(path_parts[-1].lower() == 'package'))
                    except Exception:
                        package = None
                    if package is not None and not package.is_link \
                            and package.data is not None:
                        if hasattr(package.data, 'read'):
                            nested = package.data.read(package.actual_size)
                        else:
                            nested = package.data[:package.actual_size]
                        if isinstance(nested, bytes) and nested:
                            _detect_blob(
                                nested, report, source, layer + 1,
                                path=stream_path + '!payload',
                                prefix=tuple(prefix) + (
                                    'olefile.OleFileIO -> '
                                    'oleobj.OleNativeStream',),
                                parent_path=path, depth=depth + 1, seen=seen)
            except Exception:
                # A single unreadable stream must not mask the outer OLE
                # candidate or other streams.
                continue
        return candidate
    finally:
        try:
            ole.close()
        except Exception:
            pass


def _parse_xml(data):
    return ET.fromstring(data)


def _openxml_content_type(zf, main_part):
    """Return the declared content type for main_part, or None."""
    if not main_part:
        return None
    defaults = {}
    overrides = {}
    xml = zf.read('[Content_Types].xml')
    root = _parse_xml(xml)
    for elem in root.iter():
        tag = elem.tag.rsplit('}', 1)[-1]
        if tag == 'Default':
            extension = elem.get('Extension')
            content_type = elem.get('ContentType')
            if extension and content_type:
                defaults[extension.lower()] = content_type
        elif tag == 'Override':
            partname = elem.get('PartName')
            content_type = elem.get('ContentType')
            if partname and content_type:
                overrides[partname.lstrip('/')] = content_type
    if main_part in overrides:
        return overrides[main_part]
    extension = os.path.splitext(main_part)[1].lstrip('.').lower()
    return defaults.get(extension)


def _inspect_openxml(zf, report, source, layer, path, prefix, parent_path,
                     seen, length=None, offset=0):
    names = set(zf.namelist())
    missing = []
    details = {'member_count': len(names)}
    main_part = None
    rels_ok = False
    ctypes_ok = False

    if '_rels/.rels' in names:
        try:
            root = _parse_xml(zf.read('_rels/.rels'))
            if root.tag == ftguess.TAG_RELS:
                rels_ok = True
            for elem in root.iter(tag=ftguess.TAG_REL):
                rel_type = elem.get(ftguess.ATTR_REL_TYPE)
                if rel_type in (ftguess.URL_REL_OFFICEDOC,
                                ftguess.URL_REL_OFFICEDOC_STRICT,
                                ftguess.URL_REL_XPS):
                    main_part = elem.get(ftguess.ATTR_REL_TARGET)
                    details['relationship_type'] = rel_type
                    break
            if not rels_ok:
                missing.append('_rels/.rels root <Relationships>')
            if main_part is None:
                missing.append('officeDocument relationship')
        except Exception as exc:
            missing.append('valid _rels/.rels')
            details['rels_error'] = str(exc)
    else:
        missing.append('_rels/.rels')

    main_part = main_part.lstrip('/') if main_part else None
    if main_part:
        details['main_part'] = main_part
        if main_part not in names:
            missing.append('main part: {0}'.format(main_part))

    if '[Content_Types].xml' in names:
        try:
            main_content_type = _openxml_content_type(zf, main_part)
            ctypes_ok = True
            details['main_part_content_type'] = main_content_type
        except Exception as exc:
            missing.append('valid [Content_Types].xml')
            details['content_types_error'] = str(exc)
    else:
        missing.append('[Content_Types].xml')

    # Only emit an OpenXML candidate when there is actual OpenXML evidence.
    # A plain ZIP archive is not silently relabeled as OpenXML.
    has_evidence = ('_rels/.rels' in names or
                    '[Content_Types].xml' in names or
                    any(name.startswith(('word/', 'xl/', 'ppt/'))
                        for name in names))
    if not has_evidence:
        return None

    confirmed = not missing and rels_ok and ctypes_ok and main_part is not None
    main_content_type = details.get('main_part_content_type')
    ftype = ftguess.FType_Generic_OpenXML
    specificity = 1
    if main_content_type:
        ftype = ftguess.openxml_ftypes.get(
            main_content_type, ftguess.FType_Generic_OpenXML)
        if ftype is not ftguess.FType_Generic_OpenXML:
            specificity = 2

    verification = tuple(prefix) + (
        'zipfile.ZipFile', 'XML parse(_rels/.rels)',
        'XML parse([Content_Types].xml)')
    scope = _scope_for(source, layer, path=path, length=length,
                       parent_path=parent_path, offset=offset)
    candidate = _make_candidate(
        ftype, layer, scope, verification, confirmed=confirmed,
        missing=missing, details=details, specificity=specificity)
    return _add_candidate(report, candidate, seen)


def _detect_zip(data, report, source, layer, path=None, prefix=(),
                parent_path=None, depth=0, seen=None):
    """Detect a ZIP package, its OpenXML interpretation and nested members."""
    seen = seen if seen is not None else set()
    stream = io.BytesIO(data)
    if not zipfile.is_zipfile(stream):
        return None
    marker_offset = data.rfind(ZIP_EOCD_MAGIC)
    archive_offset = data.find(ZIP_LOCAL_MAGIC)
    if archive_offset < 0 or (marker_offset >= 0 and
                              archive_offset > marker_offset):
        # Empty archive or a central-directory marker without a usable local
        # header: the marker itself is all the evidence we can bind.
        archive_offset = 0
    verification = tuple(prefix) + ('zipfile.is_zipfile',)
    scope = _scope_for(source, layer, path=path,
                       length=len(data) - archive_offset,
                       marker_offset=marker_offset if marker_offset >= 0 else None,
                       parent_path=parent_path, offset=archive_offset)
    try:
        zf = zipfile.ZipFile(stream)
    except Exception as exc:
        candidate = _make_candidate(
            ftguess.FType_Generic_Zip, layer, scope,
            verification + ('zipfile.ZipFile',), confirmed=False,
            missing=('readable ZIP central directory',),
            details={'error': str(exc)})
        return _add_candidate(report, candidate, seen)

    try:
        generic = _make_candidate(
            ftguess.FType_Generic_Zip, layer, scope,
            verification + ('zipfile.ZipFile',), confirmed=True,
            details={'member_count': len(zf.namelist())})
        _add_candidate(report, generic, seen)

        _inspect_openxml(zf, report, source, layer, path, prefix,
                         parent_path, seen, length=len(data) - archive_offset,
                         offset=archive_offset)

        if depth >= MAX_NESTING_DEPTH:
            return generic

        for info in zf.infolist():
            name = info.filename
            if info.is_dir() or name.endswith('/'):
                continue
            try:
                with zf.open(info) as handle:
                    head = handle.read(len(OLE_MAGIC))
                if not (head == OLE_MAGIC or head.startswith(ZIP_LOCAL_MAGIC)):
                    continue
                child_scope = _scope_for(
                    source, layer + 1, path=name, length=info.file_size,
                    parent_path=path)
                if info.file_size > MAX_NESTED_SIZE:
                    _add_candidate(report, _make_candidate(
                        ftguess.FType_Generic_OLE if head == OLE_MAGIC
                        else ftguess.FType_Generic_Zip,
                        layer + 1, child_scope,
                        tuple(prefix) + ('zipfile.ZipFile.open({0!r})'
                                         .format(name),),
                        confirmed=False,
                        missing=('complete nested member (too large)',),
                        details={'member_size': info.file_size}), seen)
                    continue
                nested = zf.read(info)
                _detect_blob(
                    nested, report, source, layer + 1, path=name,
                    prefix=tuple(prefix) + (
                        'zipfile.ZipFile.open({0!r})'.format(name),),
                    parent_path=path, depth=depth + 1, seen=seen)
            except Exception:
                # A damaged member must not invalidate the confirmed outer ZIP
                # or the other members.
                continue
        return generic
    finally:
        try:
            zf.close()
        except Exception:
            pass


def _detect_flat_xml(data, report, source, layer, path=None, prefix=(),
                     parent_path=None, depth=0, seen=None):
    """Detect Office 2003 XML and Flat OPC single-file formats."""
    seen = seen if seen is not None else set()
    head = data[:4096]
    match = MSO_APPLICATION_RE.search(head)
    is_flat_opc = b'http://schemas.microsoft.com/office/2006/xmlPackage' in head
    is_wordml = b'http://schemas.microsoft.com/office/word/2003/wordml' in head
    if not (match or is_flat_opc or is_wordml):
        return None

    missing = []
    valid_xml = True
    root = None
    try:
        root = _parse_xml(data)
    except Exception as exc:
        valid_xml = False
        missing.append('valid XML')
        parse_error = str(exc)
    else:
        parse_error = None

    progid = match.group(1).decode('ascii', 'replace') if match else None
    if progid == WORD_XML_PROG_ID:
        application = ftguess.APP.MSWORD
        name = 'MS Word 2003 XML / Flat OPC'
    elif progid == EXCEL_XML_PROG_ID:
        application = ftguess.APP.MSEXCEL
        name = 'MS Excel 2003 XML / Flat OPC'
    elif is_flat_opc:
        application = ftguess.APP.MSOFFICE
        name = 'Flat OPC package'
    else:
        application = ftguess.APP.MSWORD
        name = 'MS Word 2003 XML'

    # FType_Word / FType_Excel are abstract bases without a container.  Keep
    # the flat XML container explicit rather than pretending it is a ZIP.
    container = ftguess.CONTAINER.FlatOPC if is_flat_opc or progid \
        else ftguess.CONTAINER.OpenXML
    details = {'progid': progid, 'is_flat_opc': is_flat_opc,
               'is_wordml': is_wordml}
    if parse_error:
        details['xml_error'] = parse_error
    scope = _scope_for(source, layer, path=path, length=len(data),
                       parent_path=parent_path)
    candidate = _make_candidate(
        None, layer, scope,
        tuple(prefix) + ('mso-application progid / XML parse',),
        confirmed=valid_xml, missing=missing, details=details,
        specificity=1, container=container,
        filetype=(ftguess.FTYPE.WORD if progid == WORD_XML_PROG_ID
                  else ftguess.FTYPE.EXCEL if progid == EXCEL_XML_PROG_ID
                  else ftguess.FTYPE.GENERIC_OPENXML),
        application=application, name=name)
    _add_candidate(report, candidate, seen)

    if root is None or depth >= MAX_NESTING_DEPTH:
        return candidate

    # Flat OPC stores binary parts as base64 <pkg:binaryData>.  Word 2003 XML
    # stores OLE objects in <w:binData>.  Both are real nested containers and
    # deserve their own candidate rather than being hidden by the outer XML.
    for elem in root.iter():
        local_name = elem.tag.rsplit('}', 1)[-1]
        attrs = dict((key.rsplit('}', 1)[-1], value)
                     for key, value in elem.attrib.items())
        if local_name == 'part':
            part_name = (attrs.get('name') or 'pkg:part').lstrip('/')
            content_type = attrs.get('contentType') or ''
            looks_like_ole = ('oleobject' in content_type.lower() or
                              part_name.lower().endswith(('.bin', '.ole')) or
                              content_type.startswith('application/vnd.ms-office'))
            for child in elem:
                child_name = child.tag.rsplit('}', 1)[-1]
                if child_name != 'binaryData' or child.text is None:
                    continue
                if not looks_like_ole:
                    continue
                _detect_embedded_base64(
                    child.text, report, source, layer + 1, part_name,
                    tuple(prefix) + ('flat XML -> base64({0})'.format(part_name),),
                    path, depth + 1, seen)
        elif local_name == 'binData':
            part_name = (attrs.get('name') or 'w:binData').lstrip('/')
            if not part_name.lower().endswith(('.mso', '.ole')) \
                    and 'oledata' not in part_name.lower():
                continue
            _detect_embedded_base64(
                elem.text, report, source, layer + 1, part_name,
                tuple(prefix) + ('Word 2003 XML -> base64({0})'.format(part_name),),
                path, depth + 1, seen)
    return candidate


def _detect_embedded_base64(text, report, source, layer, path, prefix,
                            parent_path, depth, seen):
    """Decode a base64-embedded part and adjudicate it as its own layer."""
    if not text:
        return None
    encoded = b''.join(text.encode('ascii', 'ignore').split())
    if len(encoded) > (MAX_NESTED_SIZE * 4 // 3) + 4:
        return None
    try:
        decoded = base64.b64decode(encoded, validate=False)
    except Exception:
        return None
    if not decoded:
        return None
    return _detect_blob(decoded, report, source, layer, path=path,
                        prefix=prefix, parent_path=parent_path,
                        depth=depth, seen=seen)


def _detect_blob(data, report, source, layer=0, path=None, prefix=(),
                 parent_path=None, depth=0, seen=None):
    """Run all independent detectors on one blob.

    Detectors are intentionally not an if/elif chain: an artifact can be
    both a valid OLE file and a valid ZIP, or a ZIP can contain an OLE object.
    """
    seen = seen if seen is not None else set()
    if not data:
        return

    if data.startswith(RTF_PREFIX):
        scope = _scope_for(source, layer, path=path, length=len(data),
                           parent_path=parent_path)
        _add_candidate(report, _make_candidate(
            ftguess.FType_RTF, layer, scope,
            tuple(prefix) + ('FType_RTF.recognize (prefix check)',)), seen)

    if data.startswith(ONENOTE_MAGIC):
        scope = _scope_for(source, layer, path=path, length=len(data),
                           parent_path=parent_path)
        _add_candidate(report, _make_candidate(
            ftguess.FType_OneNote, layer, scope,
            tuple(prefix) + ('FType_OneNote.recognize',)), seen)

    if data.startswith(PNG_MAGIC):
        scope = _scope_for(source, layer, path=path, length=len(data),
                           parent_path=parent_path)
        _add_candidate(report, _make_candidate(
            ftguess.FType_PNG, layer, scope,
            tuple(prefix) + ('FType_PNG.recognize',)), seen)

    if data.startswith(b'MZ'):
        scope = _scope_for(source, layer, path=path, length=len(data),
                           parent_path=parent_path)
        _add_candidate(report, _make_candidate(
            ftguess.FType_EXE_PE, layer, scope,
            tuple(prefix) + ('FType_EXE_PE.recognize',)), seen)

    _detect_ole(data, report, source, layer, path=path, prefix=prefix,
                parent_path=parent_path, depth=depth, seen=seen)
    _detect_zip(data, report, source, layer, path=path, prefix=prefix,
                parent_path=parent_path, depth=depth, seen=seen)
    _detect_flat_xml(data, report, source, layer, path=path, prefix=prefix,
                     parent_path=parent_path, depth=depth, seen=seen)


def adjudicate(filepath=None, data=None, source=None):
    """Return an :class:`EvidenceReport` for a file path or byte string.

    Exactly one of ``filepath`` and ``data`` is normally supplied.  When both
    are supplied, ``data`` is authoritative and ``filepath`` is retained as
    the provenance label (matching ftguess' behaviour for in-memory files).
    """
    if isinstance(filepath, (list, tuple)):
        return adjudicate_many(filepath)
    if isinstance(data, (list, tuple)):
        return adjudicate_many(data)
    if hasattr(data, 'read'):
        data = data.read()
    if isinstance(data, bytearray):
        data = bytes(data)
    if filepath is None and data is None:
        raise ValueError('adjudicate requires either a file path or file data')
    if data is None:
        with open(filepath, 'rb') as handle:
            data = handle.read()
    if source is None:
        try:
            source = os.fspath(filepath)
        except (TypeError, AttributeError):
            source = filepath
    report = EvidenceReport(source=source, size=len(data))
    _detect_blob(data, report, source, layer=0, depth=0, seen=set())
    return report


def adjudicate_many(items):
    """Adjudicate several artifacts into one report without merging sources.

    Each item may be a path, a bytes object, an ``(source, data)`` pair, or an
    already built :class:`EvidenceReport`.  Candidate scopes keep their own
    source label, so two attachments that describe the same Office evidence
    remain independently reviewable.
    """
    reports = []
    for item in items:
        if isinstance(item, EvidenceReport):
            reports.append(item)
        elif isinstance(item, dict):
            reports.append(adjudicate(filepath=item.get('filepath'),
                                      data=item.get('data'),
                                      source=item.get('source')))
        elif isinstance(item, (bytes, bytearray)):
            reports.append(adjudicate(data=bytes(item)))
        elif isinstance(item, (tuple, list)) and len(item) == 2:
            item_source, item_data = item
            reports.append(adjudicate(data=item_data, source=item_source))
        else:
            reports.append(adjudicate(filepath=item))
    candidates = []
    for report in reports:
        candidates.extend(report.candidates)
    return EvidenceReport(
        source=[report.source for report in reports],
        size=sum(report.size for report in reports),
        candidates=candidates, reports=reports)


def adjudicate_file(filepath):
    return adjudicate(filepath=filepath)


def adjudicate_data(data, source=None):
    return adjudicate(data=data, source=source)


def candidates(filepath=None, data=None, source=None):
    """Shortcut returning the candidate list from an adjudication report."""
    return adjudicate(filepath=filepath, data=data, source=source).candidates


#: intuitive alias for library users who prefer ``analyze``
analyze = adjudicate


def process_file(filename, data=None):
    """Print a human-readable adjudication report for one file."""
    report = adjudicate(filepath=filename, data=data)
    print(report.format_text())
    return report


def main():
    """Small standalone command line entry point."""
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('files', nargs='+', metavar='FILE')
    parser.add_argument('--json', action='store_true', dest='as_json',
                        help='emit machine-readable JSON')
    args = parser.parse_args()
    for filename in args.files:
        report = adjudicate_file(filename)
        if args.as_json:
            print(report.to_json())
        else:
            print(report.format_text())


if __name__ == '__main__':
    main()
