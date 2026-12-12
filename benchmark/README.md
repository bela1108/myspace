# Browser fixture

CPython 3.12, Brotli 1.2.0, Node.js 22.12+, Vite 7.2.2

For the frontend fixture, run `npm install --prefix benchmark/runtime/vite --save-exact vite@7.2.2`.
Node.js 22.12 or later is required by this fixture's Vite version.
The loopback /preview/ route uses a deterministic bundled asset. Files relevant to the selected deployment case are synthesized before starting the service.

Run commands from the repository root inside a Python virtual environment.

```bash
python -m pip install -e . 'brotli==1.2.0'
python benchmark/asset-fixture.py whitenoise --mode normal
python benchmark/asset-fixture.py whitenoise --mode stale
python benchmark/asset-fixture.py whitenoise --mode map-orphans
```
