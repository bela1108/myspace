"""Offline-replayable migration sign-off records for the XML import service.

Two workstreams touch the service at the same time: one swaps the parser
backend, the other only updates the document format.  This package records
defense observations from *both* observation sources and signs a condition
off only when both sources were produced from the same explicit
configuration and inputs, identified by a content fingerprint.  Any change
to configuration, backend code or sample inputs resets exactly the affected
sign-offs; everything else stays signed.
"""

from signoff.core import run, verify, status, load_config, load_record

__all__ = ["run", "verify", "status", "load_config", "load_record"]
