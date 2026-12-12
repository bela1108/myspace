# Nested dashboard tabs and charts

The baseline uses Starlette-Admin's own CustomView, TabsWidget, ChartWidget, templates, and production frontend assets at `6b309b0a5d9a88f21c280e30d6b179125c3fc594`. It serves synthetic 70-point readings as part of the dashboard. Neither a database nor an asset download is required.

From the pinned Starlette-Admin checkout containing this fixture:

```sh
python3 -m venv .venv
.venv/bin/python -m pip install . 'uvicorn==0.54.0'
STARLETTE_ADMIN_SOURCE="$PWD" DS_PYTHON="$PWD/.venv/bin/python" node benchmark/dashboard-chart-activation/browser.mjs
```

Use Node 22 or newer and Chrome. Set `DS_CHROME` to select the executable. The probe opens a cold dashboard on a temporary loopback port, visits Archive and Diagnostics, reloads the same browser tab, tries the restored legend, then switches to Overview and returns to Archive. It reports chart constructors, visible and rendered charts, hidden SVG node counts, storage positions, and collapsed legend state.
