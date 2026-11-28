from __future__ import print_function
import hashlib

from .util import AbstractKeystoreEntry

__all__ = [
    "DeploymentBatch",
    "CertificateImpact",
    "ImpactInventory",
    "build_impact_inventory",
]


class DeploymentBatch(object):
    """A read-only deployment unit containing a region's keystore data."""

    def __init__(self, batch_id, region, keystore):
        object.__setattr__(self, "batch_id", batch_id)
        object.__setattr__(self, "region", region)
        object.__setattr__(self, "keystore", keystore)

    def __setattr__(self, name, value):
        raise AttributeError("DeploymentBatch objects are read-only")

    @property
    def public_certificates(self):
        return tuple(sorted(self.keystore.certs.items()))


class CertificateImpact(object):
    """Read-only impact information for one public certificate in a deployment batch."""

    def __init__(self, batch_id, region, alias, public_cert, public_digest,
                 approved_replacement, approved_replacement_digest):
        object.__setattr__(self, "batch_id", batch_id)
        object.__setattr__(self, "region", region)
        object.__setattr__(self, "alias", alias)
        object.__setattr__(self, "public_cert", bytes(public_cert))
        object.__setattr__(self, "public_digest", public_digest)
        object.__setattr__(self, "approved_replacement",
                           bytes(approved_replacement) if approved_replacement is not None else None)
        object.__setattr__(self, "approved_replacement_digest", approved_replacement_digest)

    def __setattr__(self, name, value):
        raise AttributeError("CertificateImpact objects are read-only")


class ImpactInventory(object):
    """Read-only collection of certificate impacts grouped by deployment batch."""

    def __init__(self, impacts):
        object.__setattr__(self, "impacts", tuple(impacts))

    def __setattr__(self, name, value):
        raise AttributeError("ImpactInventory objects are read-only")

    def __iter__(self):
        return iter(self.impacts)

    def __len__(self):
        return len(self.impacts)

    def __getitem__(self, index):
        return self.impacts[index]

    def __eq__(self, other):
        if not isinstance(other, ImpactInventory):
            return NotImplemented
        return self.impacts == other.impacts

    def __ne__(self, other):
        result = self.__eq__(other)
        if result is NotImplemented:
            return result
        return not result

    def by_batch(self, batch_id):
        return tuple(impact for impact in self.impacts if impact.batch_id == batch_id)


def _certificate_digest(certificate):
    return hashlib.sha256(certificate).hexdigest()


def build_impact_inventory(batches, approved_replacements=None):
    """
    Build a read-only inventory of public certificate impacts for deployment batches.

    :param list batches: :class:`DeploymentBatch` instances to inspect.
    :param dict approved_replacements: Optional mapping of batch ID to a mapping from
        current certificate SHA-256 hex digest to approved replacement certificate bytes.
        Approvals are looked up by batch ID, so the same certificate in another region is
        not treated as approved unless that region has its own entry.
    """
    if approved_replacements is None:
        approved_replacements = {}
    if not isinstance(approved_replacements, dict):
        raise TypeError("approved_replacements must be a dictionary")
    approved_replacements = dict(approved_replacements)

    impacts = []
    for batch in batches:
        if not isinstance(batch, DeploymentBatch):
            raise TypeError("batches must contain DeploymentBatch objects")

        raw_batch_approvals = approved_replacements.get(batch.batch_id, {})
        if not isinstance(raw_batch_approvals, dict):
            raise TypeError("approved replacements for batch '%s' must be a dictionary" % batch.batch_id)
        batch_approvals = dict(raw_batch_approvals)
        for alias, entry in batch.public_certificates:
            if not isinstance(entry, AbstractKeystoreEntry):
                continue

            public_digest = _certificate_digest(entry.cert)
            replacement = batch_approvals.get(public_digest)
            replacement_digest = _certificate_digest(replacement) if replacement is not None else None
            impacts.append(CertificateImpact(
                batch.batch_id,
                batch.region,
                alias,
                entry.cert,
                public_digest,
                replacement,
                replacement_digest,
            ))

    return ImpactInventory(impacts)
