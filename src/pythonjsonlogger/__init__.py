### IMPORTS
### ============================================================================
## Future

## Standard Library
import warnings

## Installed

## Application
from . import json
from . import utils
from .aggregation import (
    AggregatingHandler,
    AggregatingJsonHandler,
    InMemoryAggregator,
    InMemoryHandler,
    JsonAggregatingHandler,
)

### CONSTANTS
### ============================================================================
ORJSON_AVAILABLE = utils.package_is_available("orjson")
MSGSPEC_AVAILABLE = utils.package_is_available("msgspec")
