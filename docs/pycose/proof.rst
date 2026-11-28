Signature Delivery Proofs
=========================

A delivery proof connects the three elements that a packaging team has to
compare when a signed COSE message is handed to a customer:

1. the signature algorithm description (name and COSE algorithm identifier);
2. the key type (EC2/OKP/RSA, including curve or RSA modulus size);
3. the verification result on the data that was actually signed.

The proof is always built from the signature that is already present on the
message. The payload is never re-signed and the legacy
:meth:`~pycose.messages.signcommon.SignCommon.compute_signature`,
:meth:`~pycose.messages.signcommon.SignCommon.verify_signature` and
:meth:`~pycose.messages.sign1message.Sign1Message.encode` interfaces keep
their original return values.

Every result carries the policy clause that describes the algorithm. The
clauses follow RFC 8152: ECDSA and RSA algorithms are listed in Section 8.1
and EdDSA in Section 8.2. When the accepted policy changes, update
:data:`~pycose.proof.SIGNATURE_POLICY` and the new clause is attached to the
resulting proofs automatically.

Sign1 messages
---------------

.. doctest::

    >>> from pycose.messages import Sign1Message
    >>> from pycose.keys import EC2Key
    >>> key = EC2Key.generate_key(crv='P_256', optional_params={'ALG': 'ES256'})
    >>> msg = Sign1Message(phdr={'ALG': 'ES256'}, payload=b'delivery')
    >>> msg.key = key
    >>> decoded = Sign1Message.decode(msg.encode())
    >>> decoded.key = key
    >>> proof = decoded.signature_proof()
    >>> proof.valid
    True
    >>> proof.algorithm
    'ES256'
    >>> proof.clause
    'RFC 8152 Section 8.1'

Sign messages with multiple signers
------------------------------------

Call :meth:`~pycose.messages.signmessage._SignMessage.signature_proofs` to
receive one proof per COSE signature structure.

.. module:: pycose.proof

.. autoclass:: SignatureProof
    :members:

.. autoclass:: SignaturePolicy
    :members:

.. autofunction:: build_signature_proof

.. autofunction:: list_signature_policies

.. autodata:: SIGNATURE_POLICY
