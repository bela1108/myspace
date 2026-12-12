# Survey label browser build fixture

Run from the FontTools checkout with Python 3.11 or later.

```sh
python -m venv .venv
. .venv/bin/activate
python -m pip install -e . brotli
python benchmark/font_lab.py
```

The script uses FontBuilder to generate a deterministic synthetic TTF, publishes a WOFF2 file through FontTools, and starts a loopback preview. No separate source font, Node package, or assets server is needed. The script prints its URL.

Both preview panels start on the common RX string. Their Axis and Lumen buttons select two different groups of extended Latin equipment marks. The fixture includes OpenType ligatures for the common string and for the displayed equipment strings. At the 100 px font size, widths from the full single-font reference are 103 px for RX, 79, 83, and 87.5 px for Axis, and 96, 98.5, and 109 px for Lumen.

Use Chromium Network to inspect font requests before clicking, after changing each panel, and after returning to a previous selection. Chromium Elements or DOM measurements can verify the widths. The local `/audit` endpoint lists the font files actually requested and their response body lengths.
