import logging
import os
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, BinaryIO, Optional, Union

logger = logging.getLogger(__name__)
logger.addHandler(logging.NullHandler())


@dataclass(frozen=True)
class DeliveryDiagnostic:
    stage: str
    target: Optional[str] = None
    temporary: Optional[str] = None


class AtomicOutputError(OSError):
    pass


class DirectOutput:
    def __init__(self, outfile: BinaryIO):
        self.outfile = outfile

    def __enter__(self) -> BinaryIO:
        return self.outfile

    def __exit__(self, exc_type, exc_value, traceback) -> bool:
        return False


class AtomicOutput:
    def __init__(
        self,
        outfile: Union[str, os.PathLike[str], BinaryIO],
        diagnostic: Optional[Any] = None,
    ):
        self.outfile = outfile
        self.diagnostic = diagnostic
        self.path: Optional[Path] = None
        self.temporary_path: Optional[Path] = None
        self.temporary_file: Optional[BinaryIO] = None
        self._stream: Optional[BinaryIO] = None
        self._using_path = hasattr(outfile, "__fspath__") or isinstance(outfile, str)

    def __enter__(self) -> BinaryIO:
        if self.diagnostic is not None and not callable(self.diagnostic):
            raise TypeError("diagnostic must be callable")

        if self._using_path:
            self.path = Path(os.fspath(self.outfile))
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self._report("begin", target=str(self.path))
            self.temporary_file = tempfile.NamedTemporaryFile(
                mode="w+b",
                dir=self.path.parent,
                prefix="." + self.path.name + ".",
                suffix=".tmp",
                delete=False,
            )
            self.temporary_path = Path(self.temporary_file.name)
            self._stream = self.temporary_file
            self._report(
                "temporary_created",
                target=str(self.path),
                temporary=str(self.temporary_path),
            )
        else:
            self.path = None
            self.temporary_path = None
            self.temporary_file = tempfile.SpooledTemporaryFile(mode="w+b")
            self._stream = self.temporary_file
            target_name = getattr(self.outfile, "name", None)
            self._report("begin", target=target_name)

        return self._stream

    def __exit__(self, exc_type, exc_value, traceback) -> bool:
        if exc_type is None:
            try:
                self._commit()
            except BaseException:
                self._cleanup()
                raise
        else:
            self._cleanup()
        return False

    def _run_diagnostic(self, event: DeliveryDiagnostic) -> None:
        if self.diagnostic is None:
            return
        try:
            self.diagnostic(event)
        except Exception:
            logger.debug("Delivery diagnostic callback failed", exc_info=True)

    def _commit(self) -> None:
        if self._stream is None:
            raise AtomicOutputError("Atomic output was not opened")

        self._report("flush")
        self._stream.flush()

        if self._using_path:
            if (
                self.temporary_file is None
                or self.temporary_path is None
                or self.path is None
            ):
                raise AtomicOutputError("Atomic file output is not initialized")

            self._report("fsync", temporary=str(self.temporary_path))
            os.fsync(self.temporary_file.fileno())
            self.temporary_file.close()
            self.temporary_file = None

            self._report(
                "replace", target=str(self.path), temporary=str(self.temporary_path)
            )
            os.replace(self.temporary_path, self.path)
            self.temporary_path = None
            self._report("committed", target=str(self.path))
            return

        self._report("copy")
        self._stream.seek(0)
        while True:
            chunk = self._stream.read(1024 * 1024)
            if not chunk:
                break
            written = self.outfile.write(chunk)
            expected = len(chunk)
            if written is not None and written != expected:
                raise OSError(
                    "Short write to output stream: expected {} bytes, wrote {} bytes".format(
                        expected, written
                    )
                )

        flush = getattr(self.outfile, "flush", None)
        if callable(flush):
            flush()
        self._report("committed", target=getattr(self.outfile, "name", None))

    def _cleanup(self) -> None:
        if self.temporary_file is not None:
            try:
                self.temporary_file.close()
            except OSError:
                logger.debug("Failed to close temporary output", exc_info=True)
            self.temporary_file = None

        if self.temporary_path is not None:
            try:
                self.temporary_path.unlink()
            except FileNotFoundError:
                pass
            except OSError:
                logger.debug("Failed to remove temporary output", exc_info=True)
            self._report("rolled_back", temporary=str(self.temporary_path))
            self.temporary_path = None
        else:
            self._report(
                "rolled_back",
                target=str(self.path) if self.path is not None else None,
            )

    def _report(
        self, stage: str, target: Optional[str] = None, temporary: Optional[str] = None
    ) -> None:
        event = DeliveryDiagnostic(stage=stage, target=target, temporary=temporary)
        logger.debug("%s", event)
        self._run_diagnostic(event)
