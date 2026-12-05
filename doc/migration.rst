.. module:: dns.migration
.. _migration:

DNS Migration Previews
======================

The dns.migration module builds a preview for moving a selected subset of
records from a source zone (for example a test zone) into a destination zone
(for example a partner review zone).  It is built on the dns.name and
dns.zone interfaces and performs the following workflow:

* Rebind relative owner names and relative name-bearing rdata fields
  (CNAME, NS, PTR, MX, SRV and similar) from the source origin onto the
  destination origin.  Absolute names outside the source zone, such as
  public CDN aliases, are preserved.
* Follow alias targets hop by hop, including CNAME chains.
* Compute the transitive closure of supplementary records needed for the
  migrated records to resolve (for example the A and AAAA records behind a
  CNAME target).
* Apply a disclosure policy with protected (confidential) zone suffixes.
  A migration item whose closure reaches a protected name is excluded from
  the public package and turned into an internal audit entry that keeps the
  real dependency names and a redacted partner-safe summary.
* Scan every rendered public output with a fail-closed leak guard, so an
  internal dependency name can never be emitted on the public ticket.

The examples/migration_preview.py program runs the canonical
test-zone to partner-review scenario (including the pair of records that
look like local-name changes but diverge because one closure is public and
the other reaches a confidential operations zone) and writes
public_package.zone, public_manifest.json, audit_list.json and
audit_report.md into the chosen output directory.

.. automodule:: dns.migration
   :members:
   :show-inheritance:
