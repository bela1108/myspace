from __future__ import annotations


def resolve_volume_start(
    offset: int | None = None,
    sector_offset: int | None = None,
    *,
    image_offset: int = 0,
    image_sector: int | None = None,
    partition_offset: int | None = None,
    partition_sector: int | None = None,
    logical_sector_size: int = 512,
) -> tuple[int, int, int, int | None, int | None]:
    """Resolve the byte offsets that describe where a volume starts.

    There are two coordinate systems involved:

    * Offsets relative to the supplied file handle (``offset`` and
      ``sector_offset``). These are used to actually read data.
    * Offsets relative to the original image (``partition_offset`` and
      ``partition_sector``). These are the coordinates a forensic report should
      use. ``image_offset`` states where byte zero of the supplied file handle
      lives in that original image. This makes it possible to describe both a
      whole disk image and an extracted single-partition image with the same
      report coordinates.

    Args:
        offset: Byte offset of the volume start relative to the file handle.
        sector_offset: Logical sector offset of the volume start relative to the
            file handle. Used when ``offset`` is not given.
        image_offset: Byte offset of the file handle's first byte in the original
            image. Defaults to zero, which is the case for a whole disk image.
        image_sector: Logical sector offset of the file handle's first byte in the
            original image.
        partition_offset: Byte offset of the volume start in the original image.
        partition_sector: Logical sector offset of the volume start in the
            original image.
        logical_sector_size: Size in bytes of a logical sector (normally 512).

    Returns:
        A tuple of ``(offset, image_offset, partition_offset, sector_offset,
        partition_sector)``. The logical sector values are ``None`` when the
        corresponding byte offset is not aligned to a logical sector.

    Raises:
        ValueError: If the supplied coordinates are inconsistent or negative.
    """
    if logical_sector_size <= 0:
        raise ValueError(f"Invalid logical sector size: {logical_sector_size}")

    if image_offset < 0:
        raise ValueError(f"Invalid image offset: {image_offset}")

    if image_sector is not None:
        if image_sector < 0:
            raise ValueError(f"Invalid image sector: {image_sector}")
        if image_offset and image_offset != image_sector * logical_sector_size:
            raise ValueError(
                f"Inconsistent image origin: image_offset ({image_offset}) "
                f"!= image_sector ({image_sector}) * logical_sector_size ({logical_sector_size})"
            )
        image_offset = image_sector * logical_sector_size

    if offset is not None and offset < 0:
        raise ValueError(f"Invalid volume offset: {offset}")

    if partition_offset is not None and partition_offset < 0:
        raise ValueError(f"Invalid partition offset: {partition_offset}")

    if partition_sector is not None and partition_sector < 0:
        raise ValueError(f"Invalid partition sector: {partition_sector}")

    if offset is None:
        if partition_offset is not None:
            offset = partition_offset - image_offset
        elif partition_sector is not None:
            offset = partition_sector * logical_sector_size - image_offset
        elif sector_offset is not None:
            offset = sector_offset * logical_sector_size
        else:
            offset = 0

    if partition_offset is not None and image_offset + offset != partition_offset:
        raise ValueError(
            f"Inconsistent partition offset: image_offset ({image_offset}) + offset ({offset}) "
            f"!= partition_offset ({partition_offset})"
        )

    if partition_sector is not None and image_offset + offset != partition_sector * logical_sector_size:
        raise ValueError(
            f"Inconsistent partition sector: image_offset ({image_offset}) + offset ({offset}) "
            f"!= partition_sector ({partition_sector}) * logical_sector_size ({logical_sector_size})"
        )

    if offset < 0:
        raise ValueError(
            f"Partition starts before the supplied image: partition offset {partition_offset}, "
            f"image offset {image_offset}"
        )

    partition_offset = image_offset + offset
    sector_offset = offset // logical_sector_size if offset % logical_sector_size == 0 else None
    partition_sector = partition_offset // logical_sector_size if partition_offset % logical_sector_size == 0 else None

    return offset, image_offset, partition_offset, sector_offset, partition_sector


def resolve_volume_length(
    partition_length: int | None = None,
    sector_count: int | None = None,
    logical_sector_size: int = 512,
) -> int | None:
    """Resolve an optional explicit volume length in bytes.

    Args:
        partition_length: Length of the partition in bytes.
        sector_count: Length of the partition in logical sectors.
        logical_sector_size: Size in bytes of a logical sector (normally 512).

    Returns:
        The length in bytes, or ``None`` when no length was supplied.

    Raises:
        ValueError: If both lengths are supplied and disagree, or if a length is negative.
    """
    if partition_length is not None and partition_length < 0:
        raise ValueError(f"Invalid partition length: {partition_length}")

    if sector_count is not None and sector_count < 0:
        raise ValueError(f"Invalid sector count: {sector_count}")

    if sector_count is not None:
        length = sector_count * logical_sector_size
        if partition_length is not None and partition_length != length:
            raise ValueError(
                f"Inconsistent partition length: partition_length ({partition_length}) "
                f"!= sector_count ({sector_count}) * logical_sector_size ({logical_sector_size})"
            )
        return length

    return partition_length
