#!/usr/bin/env python3
"""Static OOXML relationship-graph audit for archivist evidence pairs.

Compares two OOXML packages (before/after cleanup) without executing any
embedded content. For every external relationship found in the "before"
package it classifies the fate of that relationship in the "after" package:

- removed-metadata       : the Relationship element is gone from the after
                           package (metadata deleted).
- retained-disconnected  : the Relationship element still exists in the after
                           package, but it is no longer connected to the
                           document graph (unreachable from the package root
                           and/or no longer referenced by any content part).
- backend-uncovered      : the relationship type is not covered by the
                           oletools backend (oleobj.BLACKLISTED_RELATIONSHIP_
                           TYPES), so a clean backend report is not evidence
                           of removal -- still lacking proof.

For both sides the original part location (zip member path, local header
offset, sizes) of the containing .rels part is recorded.

Usage:
    python rel_graph_audit.py make-samples OUTDIR
    python rel_graph_audit.py audit BEFORE.docx AFTER.docx OUT_PREFIX
"""

import json
import posixpath
import sys
import zipfile
import xml.etree.ElementTree as ET

sys.path.insert(0, posixpath.dirname(posixpath.dirname(posixpath.abspath(__file__))))
from oletools.oleobj import BLACKLISTED_RELATIONSHIP_TYPES  # noqa: E402

REL_NS = 'http://schemas.openxmlformats.org/package/2006/relationships'
OFFICE_REL_NS = 'http://schemas.openxmlformats.org/officeDocument/2006/relationships'
REL_TAG = '{%s}Relationship' % REL_NS

CONTENT_TYPES = '''<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.main+xml"/>
</Types>
'''

ROOT_RELS = '''<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>
</Relationships>
'''

DOC_BEFORE = '''<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"
            xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"
            xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main">
  <w:body>
    <w:p><w:hyperlink r:id="rId5"><w:r><w:t>read the report</w:t></w:r></w:hyperlink></w:p>
    <w:p><w:hyperlink r:id="rId6"><w:r><w:t>mirror copy</w:t></w:r></w:hyperlink></w:p>
    <w:p><w:r><w:drawing><a:blip r:embed="rId7"/></w:drawing></w:r></w:p>
  </w:body>
</w:document>
'''

DOC_AFTER = '''<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"
            xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"
            xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main">
  <w:body>
    <w:p><w:r><w:t>read the report</w:t></w:r></w:p>
    <w:p><w:r><w:t>mirror copy</w:t></w:r></w:p>
  </w:body>
</w:document>
'''

RELS_BEFORE = '''<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>
  <Relationship Id="rId5" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink" Target="https://evil-example.invalid/payload.html" TargetMode="External"/>
  <Relationship Id="rId6" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink" Target="https://tracker-example.invalid/pixel" TargetMode="External"/>
  <Relationship Id="rId7" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/image" Target="https://cdn-example.invalid/beacon.png" TargetMode="External"/>
</Relationships>
'''

RELS_AFTER = '''<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>
  <Relationship Id="rId6" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink" Target="https://tracker-example.invalid/pixel" TargetMode="External"/>
</Relationships>
'''

STYLES = '''<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:styles xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"/>
'''


def rels_part_for(source_part):
    """Return the .rels part name that belongs to a source part ('' = root)."""
    if source_part == '':
        return '_rels/.rels'
    base = posixpath.dirname(source_part)
    name = posixpath.basename(source_part)
    return posixpath.join(base, '_rels', name + '.rels') if base \
        else posixpath.join('_rels', name + '.rels')


def source_part_for(rels_part):
    """Inverse of rels_part_for."""
    if rels_part == '_rels/.rels':
        return ''
    base = posixpath.dirname(posixpath.dirname(rels_part))
    name = posixpath.basename(rels_part)[:-len('.rels')]
    return posixpath.join(base, name) if base else name


def resolve_target(source_part, target):
    """Resolve an internal relationship target against its source part."""
    base = posixpath.dirname(source_part)
    return posixpath.normpath(posixpath.join(base, target)).lstrip('/')


class PackageSnapshot(object):
    """Static, read-only snapshot of an OOXML package's relationship graph."""

    def __init__(self, path):
        self.path = path
        self.members = {}        # zip member name -> location dict
        self.relationships = []  # every Relationship element in the package
        self.content_refs = {}   # source part -> set of relationship Ids used
        self._load()

    def _load(self):
        with zipfile.ZipFile(self.path, mode='r') as archive:
            for info in archive.infolist():
                self.members[info.filename] = {
                    'member': info.filename,
                    'header_offset': info.header_offset,
                    'compressed_size': info.compress_size,
                    'uncompressed_size': info.file_size,
                }
            rels_parts = [n for n in archive.namelist() if n.endswith('.rels')]
            for rels_part in sorted(rels_parts):
                root = ET.fromstring(archive.read(rels_part))
                for elem in root.iter(REL_TAG):
                    self.relationships.append({
                        'rels_part': rels_part,
                        'source_part': source_part_for(rels_part),
                        'id': elem.get('Id'),
                        'type': elem.get('Type'),
                        'type_name': (elem.get('Type') or '').rsplit('/', 1)[-1],
                        'target': elem.get('Target'),
                        'target_mode': elem.get('TargetMode', 'Internal'),
                        'location': self.members[rels_part],
                    })
            for name in archive.namelist():
                if name.endswith('.rels') or not name.endswith('.xml'):
                    continue
                refs = set()
                try:
                    root = ET.fromstring(archive.read(name))
                except ET.ParseError:
                    continue
                for elem in root.iter():
                    for attr in elem.attrib:
                        if attr.startswith('{%s}' % OFFICE_REL_NS):
                            refs.add(elem.attrib[attr])
                self.content_refs[name] = refs

    def external_relationships(self):
        return [r for r in self.relationships
                if r['target_mode'] == 'External']

    def reachable_parts(self):
        """Parts reachable from the package root via internal relationships."""
        seen = {''}
        frontier = ['']
        while frontier:
            current = frontier.pop()
            for rel in self.relationships:
                if rel['source_part'] != current:
                    continue
                if rel['target_mode'] == 'External':
                    continue
                target = resolve_target(current, rel['target'])
                if target in self.members and target not in seen:
                    seen.add(target)
                    frontier.append(target)
        return seen

    def is_connected(self, rel):
        """A relationship is connected iff its source part is reachable from
        the package root and some content part still references its Id."""
        if rel['source_part'] not in self.reachable_parts():
            return False
        return rel['id'] in self.content_refs.get(rel['source_part'], set())


def backend_covers(type_name):
    """Whether the oletools backend (oleobj) reports this relationship type."""
    return type_name in BLACKLISTED_RELATIONSHIP_TYPES


def find_match(rel, candidates):
    """Match a before-relationship in the after package: first by containing
    part + Id, then by type + target (Id may be renumbered by a cleaner)."""
    for cand in candidates:
        if cand['rels_part'] == rel['rels_part'] and cand['id'] == rel['id']:
            return cand
    for cand in candidates:
        if cand['type'] == rel['type'] and cand['target'] == rel['target']:
            return cand
    return None


def audit(before_path, after_path):
    before = PackageSnapshot(before_path)
    after = PackageSnapshot(after_path)
    findings = []
    for rel in before.external_relationships():
        match = find_match(rel, after.external_relationships())
        entry = {
            'id': rel['id'],
            'type': rel['type'],
            'type_name': rel['type_name'],
            'target': rel['target'],
            'before_location': rel['location'],
            'before_source_part': rel['source_part'],
            'after_location': match['location'] if match else None,
            'after_source_part': match['source_part'] if match else None,
            'backend_covered': backend_covers(rel['type_name']),
        }
        if match is None:
            entry['fate'] = 'removed-metadata'
        elif not after.is_connected(match):
            entry['fate'] = 'retained-disconnected'
        else:
            entry['fate'] = 'still-active'
        if not entry['backend_covered']:
            entry['evidence'] = 'backend-uncovered'
        elif entry['fate'] == 'removed-metadata':
            entry['evidence'] = 'removal-verifiable'
        else:
            entry['evidence'] = 'removal-not-complete'
        findings.append(entry)
    return findings


def render_markdown(before_path, after_path, findings):
    lines = [
        '# OOXML relationship-graph static audit',
        '',
        '- before: ' + before_path,
        '- after: ' + after_path,
        '- method: read-only parse of every .rels part; graph reachability '
        'from package root; backend coverage baseline is '
        'oletools.oleobj.BLACKLISTED_RELATIONSHIP_TYPES.',
        '',
        '| Id (before) | Type | Target | Fate | Backend-covered | Before part location | After part location |',
        '| --- | --- | --- | --- | --- | --- | --- |',
    ]
    for f in findings:
        before_loc = '%s @0x%x' % (f['before_location']['member'],
                                   f['before_location']['header_offset'])
        after_loc = ('%s @0x%x' % (f['after_location']['member'],
                                   f['after_location']['header_offset'])
                     if f['after_location'] else '(absent)')
        lines.append('| %s | %s | %s | %s | %s | %s | %s |' % (
            f['id'], f['type_name'], f['target'], f['fate'],
            'yes' if f['backend_covered'] else 'no', before_loc, after_loc))
    removed = [f for f in findings if f['fate'] == 'removed-metadata'
               and f['backend_covered']]
    disconnected = [f for f in findings if f['fate'] == 'retained-disconnected']
    uncovered = [f for f in findings if not f['backend_covered']]
    lines += ['', '## Key findings', '']
    if removed:
        f = removed[0]
        lines.append('- REMOVED relationship: %s (%s -> %s), formerly in %s; '
                     'no matching Relationship metadata remains in the after '
                     'package.'
                     % (f['id'], f['type_name'], f['target'],
                        f['before_location']['member']))
    if disconnected:
        f = disconnected[0]
        lines.append('- RETAINED-BUT-DISCONNECTED: %s (%s -> %s) metadata '
                     'still sits in %s, but no content part references it, so '
                     'it is no longer in the document relationship graph.'
                     % (f['id'], f['type_name'], f['target'],
                        f['after_location']['member']))
    if uncovered:
        f = uncovered[0]
        lines.append('- STILL LACKING EVIDENCE: %s (%s -> %s); type %s is '
                     'outside the backend blacklist coverage, so a clean '
                     'backend report cannot prove its removal.'
                     % (f['id'], f['type_name'], f['target'], f['type_name']))
    return '\n'.join(lines) + '\n'


def make_samples(outdir):
    before = posixpath.join(outdir, 'evidence_before.docx')
    after = posixpath.join(outdir, 'evidence_after.docx')
    with zipfile.ZipFile(before, 'w', zipfile.ZIP_DEFLATED) as z:
        z.writestr('[Content_Types].xml', CONTENT_TYPES)
        z.writestr('_rels/.rels', ROOT_RELS)
        z.writestr('word/document.xml', DOC_BEFORE)
        z.writestr('word/_rels/document.xml.rels', RELS_BEFORE)
        z.writestr('word/styles.xml', STYLES)
    with zipfile.ZipFile(after, 'w', zipfile.ZIP_DEFLATED) as z:
        z.writestr('[Content_Types].xml', CONTENT_TYPES)
        z.writestr('_rels/.rels', ROOT_RELS)
        z.writestr('word/document.xml', DOC_AFTER)
        z.writestr('word/_rels/document.xml.rels', RELS_AFTER)
        z.writestr('word/styles.xml', STYLES)
    print('wrote %s and %s' % (before, after))


def main(argv):
    if len(argv) >= 2 and argv[1] == 'make-samples':
        make_samples(argv[2])
        return 0
    if len(argv) >= 5 and argv[1] == 'audit':
        before_path, after_path, out_prefix = argv[2], argv[3], argv[4]
        findings = audit(before_path, after_path)
        with open(out_prefix + '.json', 'w', encoding='utf-8') as fh:
            json.dump({'before': before_path, 'after': after_path,
                       'findings': findings}, fh, indent=2, ensure_ascii=False)
        with open(out_prefix + '.md', 'w', encoding='utf-8') as fh:
            fh.write(render_markdown(before_path, after_path, findings))
        print('wrote %s.json and %s.md' % (out_prefix, out_prefix))
        return 0
    print(__doc__)
    return 2


if __name__ == '__main__':
    sys.exit(main(sys.argv))
