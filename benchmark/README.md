# SQLAdmin list lookup fixture

Run from the SQLAdmin checkout with Python 3.10 or later and SQLite support.

```sh
python -m venv .venv
. .venv/bin/activate
python -m pip install -e . uvicorn
python benchmark/lookup_lab.py
```

The script prints the loopback URL, list route under `/backoffice/instruments`, and the seed bookmark query. To open the two selected lookups together, append `&band=High+plateau&page=1` to the printed query. The fixture creates 3,600 stations and readings in SQLite memory. The native SQLAdmin list and its shipped CSS and JavaScript handle their ordinary roles. No service state or installation files are written by the app.

The initial list response can be measured in Chromium Network for HTML body bytes and in Elements for the lookup sections. The server's `/audit` records response sizes and executed SQL for local requests. Use separate browser tabs or clear the browser cache between cold comparisons.
