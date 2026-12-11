"""Deterministic, memory-bounded tiled 2-D TV denoising."""

import numpy as np

from .utils import njit


_IMAGE_SIZE = 252
_TILE_SIZE = 126
_MAX_ACTIVE_TILES = 4


@njit
def _tv_pixel_update(value, neighbors, count, regularization):
    for i in range(1, count):
        key = neighbors[i]
        j = i - 1
        while j >= 0 and neighbors[j] > key:
            neighbors[j + 1] = neighbors[j]
            j -= 1
        neighbors[j + 1] = key

    for k in range(count + 1):
        candidate = value + regularization * (count - 2 * k)
        lower = -np.inf if k == 0 else neighbors[k - 1]
        upper = np.inf if k == count else neighbors[k]
        if lower <= candidate <= upper:
            return candidate

    kink = neighbors[0]
    best_value = kink
    best_energy = np.inf
    for k in range(count):
        candidate = neighbors[k]
        energy = 0.5 * (candidate - value) ** 2
        for j in range(count):
            energy += regularization * abs(candidate - neighbors[j])
        if energy < best_energy:
            best_energy = energy
            best_value = candidate
    return best_value


@njit
def _sweep_tile(
    image,
    output,
    tile_row,
    tile_col,
    tile_height,
    tile_width,
    regularization,
    row_cursor,
    col_cursor,
):
    max_delta = 0.0
    image_rows, image_cols = image.shape
    neighbors = np.empty(4, dtype=output.dtype)
    row_end = min(image_rows, tile_row + tile_height)
    col_end = min(image_cols, tile_col + tile_width)

    for row in range(row_cursor, row_end):
        col_start = col_cursor if row == row_cursor else tile_col
        for col in range(col_start, col_end):
            count = 0
            if row > 0:
                neighbors[count] = output[row - 1, col]
                count += 1
            if row + 1 < image_rows:
                neighbors[count] = output[row + 1, col]
                count += 1
            if col > 0:
                neighbors[count] = output[row, col - 1]
                count += 1
            if col + 1 < image_cols:
                neighbors[count] = output[row, col + 1]
                count += 1

            updated = _tv_pixel_update(
                image[row, col], neighbors, count, regularization
            )
            delta = abs(updated - output[row, col])
            if delta > max_delta:
                max_delta = delta
            output[row, col] = updated

    return max_delta


class TiledTV2D:
    """Gauss-Seidel TV denoiser with a fixed, resumable tile schedule."""

    def __init__(
        self,
        image,
        regularization=1.0,
        tile_rows=_TILE_SIZE,
        tile_cols=_TILE_SIZE,
        max_active_tiles=_MAX_ACTIVE_TILES,
        max_sweeps=10000,
        tol=1e-8,
    ):
        data = np.asarray(image)
        if data.ndim != 2 or data.shape != (_IMAGE_SIZE, _IMAGE_SIZE):
            raise ValueError("image must be a 252 by 252 two-dimensional array")
        if tile_rows <= 0 or tile_cols <= 0:
            raise ValueError("tile dimensions must be positive")
        if max_active_tiles < 1 or max_active_tiles > _MAX_ACTIVE_TILES:
            raise ValueError("max_active_tiles must be between 1 and 4")
        if regularization < 0:
            raise ValueError("regularization must be non-negative")

        self.image = np.ascontiguousarray(data, dtype=np.float64)
        self.output = self.image.copy()
        self.regularization = float(regularization)
        self.tile_rows = int(tile_rows)
        self.tile_cols = int(tile_cols)
        self.max_active_tiles = int(max_active_tiles)
        self.max_sweeps = int(max_sweeps)
        self.tol = float(tol)
        n_rows, n_cols = self.image.shape
        self.tiles = [
            (row, col)
            for row in range(0, n_rows, self.tile_rows)
            for col in range(0, n_cols, self.tile_cols)
        ]
        self.sweep = 0
        self.tile_index = 0
        self.row_cursor = self.tiles[0][0]
        self.col_cursor = self.tiles[0][1]
        self.sweep_delta = 0.0
        self.converged = False

    @property
    def active_tiles(self):
        if self.converged:
            return self.max_active_tiles
        remaining = len(self.tiles) - self.tile_index
        return min(self.max_active_tiles, remaining)

    def state_dict(self):
        return {
            "image": self.image,
            "output": self.output,
            "regularization": self.regularization,
            "tile_rows": self.tile_rows,
            "tile_cols": self.tile_cols,
            "max_active_tiles": self.max_active_tiles,
            "max_sweeps": self.max_sweeps,
            "tol": self.tol,
            "tiles": list(self.tiles),
            "sweep": self.sweep,
            "tile_index": self.tile_index,
            "row_cursor": self.row_cursor,
            "col_cursor": self.col_cursor,
            "sweep_delta": self.sweep_delta,
            "converged": self.converged,
        }

    @classmethod
    def from_state(cls, state):
        required = (
            "image",
            "output",
            "regularization",
            "tile_rows",
            "tile_cols",
            "max_active_tiles",
            "max_sweeps",
            "tol",
            "tiles",
            "sweep",
            "tile_index",
            "row_cursor",
            "col_cursor",
            "sweep_delta",
            "converged",
        )
        missing = [name for name in required if name not in state]
        if missing:
            raise ValueError("missing state fields: %s" % ", ".join(missing))
        output = np.asarray(state["output"], dtype=np.float64)
        if output.shape != np.asarray(state["image"]).shape:
            raise ValueError("image and output must have the same shape")

        restored = cls(
            state["image"],
            state["regularization"],
            state["tile_rows"],
            state["tile_cols"],
            state["max_active_tiles"],
            state["max_sweeps"],
            state["tol"],
        )
        restored.output = output.copy()
        restored.tiles = [tuple(tile) for tile in state["tiles"]]
        expected_tiles = [
            (row, col)
            for row in range(0, restored.image.shape[0], restored.tile_rows)
            for col in range(0, restored.image.shape[1], restored.tile_cols)
        ]
        if restored.tiles != expected_tiles:
            raise ValueError("invalid tile schedule in state")
        restored.sweep = int(state["sweep"])
        restored.tile_index = int(state["tile_index"])
        restored.row_cursor = int(state["row_cursor"])
        restored.col_cursor = int(state["col_cursor"])
        restored.sweep_delta = float(state["sweep_delta"])
        restored.converged = bool(state["converged"])
        if not 0 <= restored.sweep <= restored.max_sweeps:
            raise ValueError("invalid sweep in state")
        restored._validate_cursor()
        return restored

    def _validate_cursor(self):
        if self.converged:
            if self.tile_index != 0 or self.sweep_delta != 0.0:
                raise ValueError("invalid converged state")
            return
        if not 0 <= self.tile_index < len(self.tiles):
            raise ValueError("invalid tile index in state")
        tile_row, tile_col = self.tiles[self.tile_index]
        tile_bottom = min(self.image.shape[0], tile_row + self.tile_rows)
        tile_right = min(self.image.shape[1], tile_col + self.tile_cols)
        if not tile_row <= self.row_cursor < tile_bottom:
            raise ValueError("invalid row cursor in state")
        col_start = self.col_cursor if self.row_cursor == tile_row else tile_col
        if not tile_col <= col_start < tile_right:
            raise ValueError("invalid column cursor in state")

    def run(self, max_tiles=None):
        if self.converged:
            return self.output
        tile_limit = None
        if max_tiles is not None:
            tile_limit = min(self.max_active_tiles, int(max_tiles))
        processed = 0
        while self.sweep < self.max_sweeps:
            if tile_limit is not None and processed >= tile_limit:
                break
            tile_row, tile_col = self.tiles[self.tile_index]
            delta = _sweep_tile(
                self.image,
                self.output,
                tile_row,
                tile_col,
                self.tile_rows,
                self.tile_cols,
                self.regularization,
                self.row_cursor,
                self.col_cursor,
            )
            if delta > self.sweep_delta:
                self.sweep_delta = delta
            processed += 1
            self.tile_index += 1

            if self.tile_index == len(self.tiles):
                self.sweep += 1
                self.tile_index = 0
                next_row, next_col = self.tiles[0]
                self.row_cursor = next_row
                self.col_cursor = next_col
                converged = self.sweep_delta <= self.tol
                exhausted = self.sweep >= self.max_sweeps
                if converged:
                    self.converged = True
                    self.sweep_delta = 0.0
                    break
                if exhausted:
                    break
                self.sweep_delta = 0.0

            else:
                next_row, next_col = self.tiles[self.tile_index]
                self.row_cursor = next_row
                self.col_cursor = next_col

        return self.output


def tiled_denoise_tv2d(
    image,
    regularization=1.0,
    tile_rows=_TILE_SIZE,
    tile_cols=_TILE_SIZE,
    max_active_tiles=_MAX_ACTIVE_TILES,
    max_sweeps=10000,
    tol=1e-8,
):
    """Denoise a fixed-size image using deterministic tiled TV coordinate descent."""
    denoiser = TiledTV2D(
        image,
        regularization,
        tile_rows,
        tile_cols,
        max_active_tiles,
        max_sweeps,
        tol,
    )
    denoiser.run()
    if not denoiser.converged:
        raise RuntimeError("tiled TV denoising did not converge")
    return denoiser.output
