from __future__ import annotations

from typing import TYPE_CHECKING

import pytest

import dissect.etl.etl as etl_module
from dissect.etl.c_etl import c_etl

if TYPE_CHECKING:
    from collections.abc import Iterator


@pytest.fixture(autouse=True)
def _restore_etl_cstruct() -> Iterator[None]:
    """Undo module-level cstruct mocks left by buffer construction tests."""
    etl_module.c_etl = c_etl
    yield
    etl_module.c_etl = c_etl
