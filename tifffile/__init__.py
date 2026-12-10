# tifffile/__init__.py

from .tifffile import *
from .tifffile import (
    __all__ as __all__,
    __doc__ as __doc__,
    __version__,
    main as main,
)

from .physical_roi import (
    GridCoordinate as GridCoordinate,
    PhysicalBox as PhysicalBox,
    PhysicalROIBatch as PhysicalROIBatch,
    PhysicalROIReader as PhysicalROIReader,
    PhysicalROIRequest as PhysicalROIRequest,
    PhysicalROIResult as PhysicalROIResult,
    PixelMapping as PixelMapping,
    read_physical_region as read_physical_region,
    read_physical_regions as read_physical_regions,
    read_physical_roi as read_physical_roi,
    read_physical_rois as read_physical_rois,
)

# constants are repeated for documentation

__version__ = __version__
"""Tifffile version string."""
