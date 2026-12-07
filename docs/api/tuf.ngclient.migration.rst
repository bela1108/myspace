Delegation migration
====================

When delegated targets move from an old to a new role, a *delegation
migration credential* binds the two publication paths together.  The client
only accepts the new source when the target identity and the independently
recomputable release evidence from both sides agree.

A credential names the target path, the old and new roles, the validity
period, the target length and hashes on both sides, and one release evidence
record per side.  Each record contains the targets metadata version and the
sha256 of the canonical signed targets payload.  The client can therefore
recompute the entire record from local metadata instead of trusting the
credential's copies.

Client side
-----------

.. automodule:: tuf.ngclient.migration
   :members:

Local release review
--------------------

.. automodule:: tuf.repository.review
   :members:

The review is transactional: a failing credential, missing side or
split-brain target identity leaves the last trusted download set untouched.

Local metadata can be reviewed from the command line::

   python -m tuf.repository.review metadata/ \
       --credentials migration-credentials.json \
       --trusted-set trusted-download-set.json

The command returns a non-zero exit status when the review fails; the
``trusted-download-set.json`` file is only replaced after a successful
review.
