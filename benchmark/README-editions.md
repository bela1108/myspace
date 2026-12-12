# Calendar handbook fixture

From this directory use a Python environment that can run this Sphinx
checkout. The fixture uses built-in reStructuredText, Python domain and
HTML rendering. It does not import the fictional API objects.

```sh
python3 -m pip install -e ..
PYTHONPATH=.. python3 handbook_baseline.py --output /tmp/calendar-release
```

Use a new output directory for each cold run. The driver builds review and
public outputs using one shared doctree directory, edits one chapter, and
repeats the builds. Each build reports the number of matching synthetic
function names found in the chapter HTML, browser search artifact, and
object inventory, along with the number of RST documents read. The separate
logs are beside each edition's `html` directory.

To view the browser search, serve the output directory on loopback and open
`/public-warm/html/search.html?q=staff_calendar_00`.

```sh
python3 -m http.server --bind 127.0.0.1 --directory /tmp/calendar-release 8090
```
