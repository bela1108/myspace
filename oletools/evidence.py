#!/usr/bin/env python3

"""Compatibility entry point for OOXML evidence mapping."""

import sys

from oletools.ooxml import (EvidenceList, EvidenceMap, EvidenceObject,
                            EvidenceReference, build_evidence_map,
                            evidence_map, get_evidence_map,
                            iter_relationships, map_evidence)
from oletools.ooxml_evidence import main

__all__ = [
    'EvidenceList', 'EvidenceMap', 'EvidenceObject', 'EvidenceReference',
    'build_evidence_map', 'evidence_map', 'get_evidence_map',
    'iter_relationships', 'map_evidence', 'main',
]


if __name__ == '__main__':
    sys.exit(main())
