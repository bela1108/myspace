Zero-alert, under-covered sample
================================

Both Bandit reports in this directory contain ``"results": []``.  The
file-side run observed ``src/app.py`` and the configuration-entry run observed
``setup.py``.  The caller's approved release scope also contains
``scripts/publish.py``, which neither run observed.

Run the gate with::

    python -m bandit.gate tests/fixtures/gate/zero_alert/gate.json

The result is a failing gate.  Two distinct configurations provide two
independent lenses (the run IDs are not what makes them independent), but the
coverage union still misses one approved artifact.  A zero finding count is
therefore not evidence that the release scope was covered.
