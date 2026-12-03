from pathlib import Path

import pytest

_ASSETS = Path(__file__).parent.parent / 'assets'


@pytest.fixture
def asset():
    def _asset(name: str):
        asset_path = _ASSETS / name
        assert asset_path.exists(), f'Asset not found: {asset_path}'
        return asset_path

    return _asset
