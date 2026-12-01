Read-only certificate audits
============================

.. py:module:: jks.audit

Certificate renewals often leave several archived stores behind: an old JKS
used during a migration window and a new BKS that will replace it, for example.
Auditing such an archive means answering questions that the regular keystore
API does not address directly:

* Which certificates are registered in which store, under which alias?
* Do two certificates really carry the same public key?
* Was a certificate still valid during the approved replacement window?
* Does a subject have several certificates, possibly with different keys?
* Is there a gap between consecutive certificates, and when did the last one
  reach final retirement?

The :mod:`jks.audit` module answers these questions without modifying the
stores.  It accepts already loaded JKS, JCEKS, BKS or UBER keystores and builds
a normalized report.  It never calls ``save``, ``saves``, ``encrypt`` or
``decrypt``.

``StoreSource.from_file`` also defaults ``try_decrypt_keys`` to ``False``:
certificate material is stored in the clear, so an audit has no reason to
unlock private keys.  Pass ``try_decrypt_keys=True`` only when sealed BKS
public-key-only entries should also be included in public-key grouping.

Example
-------

.. code-block:: python

    import datetime
    import jks

    old = jks.StoreSource.from_file(
        'old-jks', 'archive/service-old.jks', 'old-password',
        store_type='jks',
        approval_start='2025-01-01', approval_end='2025-06-30',
        retired_at='2025-07-01')
    new = jks.StoreSource.from_file(
        'new-bks', 'archive/service-new.bks', 'new-password',
        store_type='bks',
        approval_start='2025-06-01', approval_end='2026-12-31')

    report = jks.audit_keystores([old, new], at='2025-08-01')

    for group in report.groups:
        print(group.key_id, group.sources, group.status_by_source)
        for registration in group.registrations:
            print(' ', registration.source_name, registration.alias,
                  registration.status, registration.authorized)

The same data is available as JSON-friendly dictionaries through
``report.as_dict()`` (or the ``to_dict()`` alias).

Grouping rules
--------------

* Certificates are grouped by the SHA-256 digest of their canonical DER
  ``SubjectPublicKeyInfo``.  Subject names are presentation metadata and are
  never used as identity.  ``AuditReport.groups_for_subject()`` therefore
  returns every group for a subject, including the same-subject/different-key
  case.
* BKS public-key entries (including decrypted sealed public-key entries) that
  are not accompanied by a certificate participate in the same grouping.  They
  have no certificate validity interval, so their ``valid`` value is ``None``
  and their status is driven by the source approval/retirement state.
* A shared public key produces one :class:`PublicKeyGroup`, but every store
  occurrence remains a separate :class:`Registration`.  Approval, validity and
  retirement are computed per registration.  ``authorization_by_source`` and
  ``status_by_source`` make this explicit: a retired old side cannot inherit
  the authorization of an active new side.
* Coverage and gaps are computed from distinct certificate validity intervals.
  A gap is reported as a ``coverage_gap`` finding when
  ``require_continuous=True`` (the default).
* Invalid certificate material is reported as an ``invalid_certificate``
  finding and as a registration with status ``invalid`` instead of aborting the
  whole audit.

Status values
-------------

``active``
    The certificate is time-valid and the store is inside its approval window.
``expired`` / ``not_yet_valid``
    The audit instant is outside the certificate's validity interval.
``unapproved``
    The certificate is time-valid but the audit instant is outside the store's
    approval window.
``retired``
    The source is explicitly retired at the audit instant.
``invalid``
    The stored value could not be decoded as an X.509 certificate.

API reference
-------------

.. autoclass:: CertificateInfo
    :members:

.. autoclass:: StoreSource
    :members:

.. autoclass:: Registration
    :members:

.. autoclass:: PublicKeyGroup
    :members:

.. autoclass:: AuditReport
    :members:

.. autoclass:: AuditFinding
    :members:

.. autofunction:: parse_certificate
.. autofunction:: public_key_identity
.. autofunction:: normalize_public_key
.. autofunction:: audit_keystores
.. autofunction:: load_source
