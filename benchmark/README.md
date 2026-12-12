# Browser fixture

CPython 3.12, Django 4.2.30, Node.js 22.12+, Vite 7.2.2

For the frontend fixture, run `npm install --prefix benchmark/runtime/vite --save-exact vite@7.2.2`.
Node.js 22.12 or later is required by this fixture's Vite version.
Open the locally served /preview/left/, /preview/pair/, /preview/reverse/, or /preview/shell/ routes.

Run commands from the repository root inside a Python virtual environment.

```bash
python -m pip install -e . 'Django==4.2.30'
python benchmark/asset-fixture.py django-vite
python benchmark/vite-cdn-fixture.py
```
