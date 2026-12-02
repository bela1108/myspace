=============
Trusted Sites
=============

.. module:: werkzeug.sites

When an application is served under more than one host name, such as
during a domain migration, it can be useful to declare which hosts may
do what. A :class:`TrustedSites` mapping records business-declared
identities and the hosts they own, with three independent roles:

-   **Service entries** may accept requests. They validate
    :attr:`.Request.host` when :attr:`.Request.trusted_sites` is set.
-   **Link destinations** are approved targets of generated absolute
    links, such as :meth:`.MapAdapter.build` with
    ``force_external=True`` and the ``Location`` produced by
    :func:`.redirect`.
-   **Legacy hosts** still serve requests during a transition, but
    generated absolute links switch to their declared canonical host.

.. code-block:: python

    from werkzeug.sites import TrustedSites

    sites = TrustedSites()
    sites.add("portal", "new.example.com", link=True)
    sites.add("portal", "old.example.com", switch_to="new.example.com")

The mapping is optional everywhere. Relative URLs are always supported
and pass through unchanged, and an undeclared host is never written
into the ``Location`` of a redirect or error response.

.. autoclass:: TrustedSites
   :members:

.. autoclass:: TrustedHost
