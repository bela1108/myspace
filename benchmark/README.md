# Map sheet asset release fixture

From this directory install this MkDocs checkout in a Python environment and
build the two synthetic editions.

```sh
python3 -m pip install -e ..
PYTHONPATH=.. python3 atlas_baseline.py --output /tmp/atlas-public
PYTHONPATH=.. python3 atlas_baseline.py --output /tmp/atlas-staff --edition staff
```

The first command builds the ordinary static publication. The second uses
MkDocs' local preview build entry point to include the draft page.
The driver prints which files from the fixture media directory were copied
and whether the draft page was emitted. Open the public fixture in a
browser to check the thumbnail and card styling.

```sh
python3 -m http.server --bind 127.0.0.1 --directory /tmp/atlas-public/site 8090
```
