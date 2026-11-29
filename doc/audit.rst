:mod:`macholib.audit` --- Static universal binary delivery checks
=================================================================

.. module:: macholib.audit
   :synopsis: Check signed universal binary slices against delivery receipts

.. function:: audit_artifact(macho, artifact_id, expected_slices,
                             delivery_receipts)

   Compare the architectures signed for *artifact_id*, the architectures
   declared by the FAT header, the Mach-O headers actually present in the
   file, and the supplied delivery receipts.

   Each receipt is retained, including duplicate receipts for one
   architecture. A duplicate receipt cannot satisfy an architecture that is
   missing from the FAT declaration or the actual Mach-O file.

   The returned :class:`ArtifactAudit` contains the normalized inputs and an
   ``issues`` tuple. Every issue has a ``status`` and, where applicable, the
   ``recipient`` responsible for that sign-off gap.
