COSE Intake Triage Strategy
===========================

The pycose.intake module (also available as pycose.triage) adds an offline
intake layer for COSE records. It answers the operational question of how a
receiving archive should route records when old, context-free envelopes and
current, strictly bound envelopes arrive together.

The module is additive: the existing CoseMessage decode/verify API and all
message classes keep their behavior.

The three lanes
---------------

Every evaluated record produces a TriageDecision with a stable lane, source
class and reason codes.

Formal catalog (formal_catalog, source standard-bound)
    A current standard envelope passes the security-column binding checks: the
    protected alg is present and matches the key algorithm, the verification
    key explicitly declares the required VERIFY operation in key_ops, and the
    additional authenticated data (AAD, external_aad) carries a current
    versioned provenance (cose-aad/2). The decision records the AAD
    version/source and the key-usage profile, and the record enters the
    repository formal catalog.

Historical read-only archive (legacy_readonly, source legacy-context-free)
    An old record without the modern context (no current AAD provenance and/or
    a key without explicit key_ops) is still verified against the original
    bytes. pycose reconstructs the signature structure from the exact encoded
    protected header carried in the CBOR envelope, so a valid signature proves
    byte integrity. The decision lists the missing binding columns and the
    record is preserved in the separate read-only legacy archive. It cannot
    enter the constrained formal catalog; new publication must use the strict
    publisher path.

Rejected (rejected)
    Bytes that are not a decodable tagged COSE message, for which no trusted
    key is available, or whose cryptographic verification/binding fails are
    rejected with stable reason codes and retained in the audit decisions.

Recording AAD provenance and key usage
---------------------------------------

AadProvenance records the AAD contract version, its source (for example caller,
trusted-context, archive-record or legacy-default-empty), its length and a
SHA-256 digest. KeyUsageProfile records the key type, key id, public
fingerprint, declared key_ops names/ids, the required operation, the header
and key algorithms and whether the binding is satisfied. Secret key
coordinates are never included in the fingerprint.

Quick start
-----------

.. code-block:: python

    from pycose.algorithms import Es256
    from pycose.keys import EC2Key
    from pycose.keys.curves import P256
    from pycose.keys.keyops import SignOp, VerifyOp
    from pycose.intake import IntakeRepository, AadProvenance

    key = EC2Key.generate_key(crv=P256)
    key.key_ops = [SignOp, VerifyOp]
    key.alg = Es256

    # raw is a COSE_Sign1 envelope produced by the sender; aad is the same
    # external AAD that was authenticated when the signature was created.
    repo = IntakeRepository()
    decision = repo.ingest(
        raw,
        key=key,
        external_aad=aad,
        aad_provenance=AadProvenance.for_aad(aad, version="cose-aad/2", source="caller"),
    )
    print(decision.summary())
    if decision.lane == "formal_catalog":
        ...  # enter the constrained formal directory
    elif decision.lane == "legacy_readonly":
        ...  # read-only historical verification / archive

For source-distinguishing historical checks without ledger writes, use
historical_verify; for a stateless auto-routing call use triage_record.

Strict real-time publication
----------------------------

New messages are published with StandardPublisher, which only implements the
current contract: the key must explicitly declare SIGN usage, the algorithm
must be known and consistent with the key, and every issued envelope records a
current AAD provenance. There is no legacy encode branch on this path;
envelopes it produces are accepted by the strict repository on re-ingestion.

.. code-block:: python

    from pycose.intake import StandardPublisher

    publisher = StandardPublisher(key)  # raises PublishContractError if SIGN is not declared
    published = publisher.publish(b"live payload", algorithm=Es256, external_aad=b"ctx")
    repo.ingest(published.envelope, key=key, external_aad=b"ctx", aad_provenance=published.aad)

策略分流（中文速览）
---------------------

- 离线收录对无上下文老记录保持兼容：老记录用原始字节与默认空 AAD 仍可完成
  验签，结论带 legacy-context-free 来源标记与 byte_integrity。
- 新收件仓按安全栏目绑定核对（protected alg 与密钥 alg/key_ops、AAD 版本
  来源）；齐全的标准新封套进入 formal_catalog 正式目录。
- 老记录即使字节完整，也只能进入 legacy_readonly 只读历史档案，不能进入
  受约束栏目的正式目录；篡改或验签失败进入 rejected。
- 实时发布只走 StandardPublisher 的现行严格契约，不经过历史兼容分支；
  老记录需要重新登记/签名后才能作为标准新封套入库。

API reference
-------------

.. module:: pycose.intake

.. autoclass:: IntakeRepository
    :members:

.. autoclass:: TriageEngine
    :members:

.. autoclass:: StandardPublisher
    :members:

.. autoclass:: IntakePolicy
    :members:

.. autoclass:: TriageDecision
    :members:

.. autoclass:: AadProvenance
    :members:

.. autoclass:: KeyUsageProfile
    :members:

.. autoclass:: IntakeKeyDirectory
    :members:

.. autoclass:: PublishContractError
    :members:

.. autofunction:: triage_record

.. autofunction:: historical_verify

.. autofunction:: profile_key_usage

.. autofunction:: key_fingerprint
