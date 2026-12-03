Relationship read policy
========================

Local stores (MemoryStore/MemorySource and FileSystemStore/FileSystemSource)
separate two kinds of visibility:

* Ordinary object filters (the DataSource.filters collection, also exposed as
  the filters constructor argument and add_filters helper).  These apply to
  every read: get, query, all_versions, Relationship discovery, and the
  endpoint objects resolved by related_to.

* Relationship filters (the DataSource.relationship_filters collection, also
  exposed as the relationship_filters constructor argument and
  add_relationship_filters helper).  These apply only when Relationship
  objects are discovered.  They are never applied to endpoint object reads.

Keeping the association policy separate is what lets a consumer restrict
which edges it may traverse without also making related_to fail to resolve
the objects on those allowed edges.

Semantics
---------

relationships() returns at most one Relationship per Relationship id, using
the most recent stored revision.  It honours the attached relationship
policy, any per-call relationship_filters argument, and the ordinary object
filters.

related_to() first discovers allowed Relationships, then resolves their
endpoint ids with ordinary object filters and the optional per-call filters
argument.  Consequently:

* A Relationship whose endpoint is absent is still discoverable, but that
  absent endpoint simply produces no result.
* If the endpoint is added to the same store later, the next related_to call
  resolves it.  No caching needs to be invalidated.
* If an endpoint id has several stored versions, the latest revision is
  returned.  Duplicate references from multiple Relationships are collapsed.
* source_ref/target_ref values may be a string, a list, or absent; the
  association APIs normalise all of these.

Archive completeness
--------------------

Read policy lives on the DataSource, not the DataSink.  Saving a MemoryStore
to a Bundle, or writing objects through a FileSystemSink, therefore keeps
every Relationship and every stored version, including Relationships that a
consumer view does not expose.  The archive remains the complete original;
eligibility only narrows what a given view returns.

Two groups, one store
---------------------

Create independent MemorySource instances over the same data dictionary,
each with its own relationship_filters policy::

    store = MemoryStore(bundle_objects)

    group_a = MemorySource(
        stix_data=store._data,
        _store=True,
        relationship_filters=Filter("id", "=", approved_relationship_id_a),
    )
    group_b = MemorySource(
        stix_data=store._data,
        _store=True,
        relationship_filters=Filter("source_ref", "=", group_b_identity_id),
    )

Both views see the exact same stored objects, but relationships() and
related_to() expose only the associations each group is eligible for.
See examples/relationship_policy_example.py for a runnable demonstration.
