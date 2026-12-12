# Browser fixture

CPython 3.12, Django 4.2.30, Webpack 5.102.1

Install Webpack using `npm install --prefix benchmark/runtime/webpack --save-exact webpack@5.102.1`.
Set `DS_WEBPACK_PACKAGE` to the absolute path of `benchmark/runtime/webpack/node_modules/webpack/package.json`.
The launcher prints a loopback address. Open /preview/script/, /preview/both/, /preview/split/, or /preview/typed/. It creates two separate versioned front-end builds.

Run commands from the repository root inside a Python virtual environment.

```bash
python -m pip install -e . 'Django==4.2.30'
python benchmark/webpack-loader-fixture.py
python benchmark/webpack-loader-fixture.py --release-format packed
```
