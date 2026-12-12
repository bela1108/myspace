# Django HTMX browser benchmark

This localhost-only fixture serves open-source HTMX 4 vendor assets from the
checked-out Python package. It compiles the example styles with Vite, creates
no database, and prints the ephemeral service URL as JSON.

Use CPython 3.13 with Django 6.1.3, Node.js 26, and Vite 7.2.2. From the repo
root, set `DS_VITE_BIN` to the absolute path of Vite's `bin/vite.js` and run
`PYTHONPATH=src python benchmark/htmx_lab.py`.

- `/head/baseline/landing` serves the calibration intake.
- `/head/interleaved/landing` serves the interleaved calibration report test.
- `/history/baseline/ice` serves the calibration notebook.
- `/trace` returns this process's local application request observations.
