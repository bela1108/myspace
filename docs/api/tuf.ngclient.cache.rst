Capacity-aware target cache
===========================

The optional capacity policy protects the currently trusted fallback and
manually approved retention items while coordinating verification, staging
cleanup and capacity waiting. It is opt-in: ``Updater`` keeps its original
download behavior unless a ``TargetCache`` is supplied.

.. code-block:: python

    from tuf.ngclient import CapacityPolicy, TargetCache, Updater

    cache = TargetCache(
        target_dir,
        CapacityPolicy(max_bytes=64 * 1024, wait_timeout=30.0),
    )
    cache.mark_trusted(fallback_path)
    cache.approve(pinned_path, reason="operator retention")

    updater = Updater(
        metadata_dir,
        "https://example.com/metadata/",
        target_dir,
        "https://example.com/targets/",
        fetcher,
        bootstrap=root_bytes,
        target_cache=cache,
    )
    targetinfo = updater.get_targetinfo("app")
    path = updater.download_target(targetinfo)

.. automodule:: tuf.ngclient.cache
   :undoc-members:
