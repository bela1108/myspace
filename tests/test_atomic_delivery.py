import io
import os
import tempfile
import unittest
from os.path import dirname, join

import olefile

from msoffcrypto import OfficeFile
from msoffcrypto.atomic import AtomicOutput, DeliveryDiagnostic

DATA_DIR = join(dirname(__file__), "inputs")
OUTPUT_DIR = join(dirname(__file__), "outputs")


class ShortWriteTarget:
    def __init__(self):
        self.write_count = 0

    def write(self, data):
        self.write_count += 1
        if self.write_count == 1:
            return max(len(data) - 1, 0)
        return len(data)


class ShortWriteFile:
    def __init__(self, path):
        self.name = path
        self.handle = open(path, "wb")
        self.write_count = 0

    def write(self, data):
        self.write_count += 1
        if self.write_count == 1:
            return max(len(data) - 1, 0)
        return self.handle.write(data)

    def flush(self):
        return self.handle.flush()

    def close(self):
        return self.handle.close()


FIXTURES = (
    ("example_password.docx", "example.docx", "Password1234_"),
    ("example_password.xlsx", "example.xlsx", "Password1234_"),
    (
        "ecma376standard_password.docx",
        "ecma376standard_password_plain.docx",
        "Password1234_",
    ),
    (
        "rc4cryptoapi_password.doc",
        "rc4cryptoapi_password_plain.doc",
        "Password1234_",
    ),
    (
        "rc4cryptoapi_password.xls",
        "rc4cryptoapi_password_plain.xls",
        "Password1234_",
    ),
    (
        "rc4cryptoapi_password.ppt",
        "rc4cryptoapi_password_plain.ppt",
        "Password1234_",
    ),
    (
        "xor_password_123456789012345.xls",
        "xor_password_123456789012345_plain.xls",
        "123456789012345",
    ),
)


class AtomicDeliveryTest(unittest.TestCase):
    def test_replace_failure_rolls_back_temporary_file(self):
        with tempfile.TemporaryDirectory() as archive_dir:
            target_path = join(archive_dir, "archive.docx")
            with open(target_path, "wb") as existing:
                existing.write(b"previous archive")

            original_replace = os.replace

            def fail_replace(source, destination):
                raise PermissionError("simulated replacement failure")

            os.replace = fail_replace
            try:
                with self.assertRaises(PermissionError):
                    with AtomicOutput(target_path) as destination:
                        destination.write(b"new plaintext")
            finally:
                os.replace = original_replace

            self.assertEqual(os.listdir(archive_dir), ["archive.docx"])
            with open(target_path, "rb") as existing_target:
                self.assertEqual(existing_target.read(), b"previous archive")

    def test_path_delivery_is_atomic_and_diagnostic(self):
        with tempfile.TemporaryDirectory() as archive_dir:
            for input_name, expected_name, password in FIXTURES:
                with self.subTest(input_name):
                    input_path = join(DATA_DIR, input_name)
                    expected_path = join(OUTPUT_DIR, expected_name)
                    target_path = join(archive_dir, "archive" + os.path.splitext(input_name)[1])
                    events = []

                    with open(input_path, "rb") as source:
                        ofile = OfficeFile(source)
                        ofile.load_key(password=password)
                        ofile.decrypt(
                            target_path,
                            atomic=True,
                            diagnostic=events.append,
                        )

                    with open(target_path, "rb") as actual, open(
                        expected_path, "rb"
                    ) as expected:
                        actual_data = actual.read()
                        expected_data = expected.read()

                    if input_name.startswith("xor_"):
                        self.assertTrue(olefile.isOleFile(io.BytesIO(actual_data)))
                        with olefile.OleFileIO(io.BytesIO(actual_data)) as actual_ole:
                            self.assertTrue(actual_ole.exists("Workbook"))
                    else:
                        self.assertEqual(actual_data, expected_data)

                    self.assertTrue(
                        any(event.stage == "temporary_created" for event in events)
                    )
                    self.assertTrue(
                        any(event.stage == "committed" for event in events)
                    )
                    self.assertIsInstance(events[0], DeliveryDiagnostic)
                    os.unlink(target_path)

            self.assertEqual(os.listdir(archive_dir), [])

    def test_short_write_to_stream_leaves_no_archive_file(self):
        input_path = join(DATA_DIR, "example_password.docx")

        with tempfile.TemporaryDirectory() as archive_dir:
            target_path = join(archive_dir, "archive.docx")
            target = ShortWriteTarget()
            target.name = target_path

            with open(input_path, "rb") as source:
                ofile = OfficeFile(source)
                ofile.load_key(password="Password1234_")

                with self.assertRaises(OSError):
                    ofile.decrypt(
                        target,
                        verify_integrity=True,
                        atomic=True,
                    )

            self.assertEqual(os.listdir(archive_dir), [])
            self.assertFalse(os.path.exists(target_path))

    def test_short_write_to_file_handle_does_not_write_plaintext(self):
        input_path = join(DATA_DIR, "example_password.docx")

        with tempfile.TemporaryDirectory() as archive_dir:
            target_path = join(archive_dir, "archive.docx")
            target = ShortWriteFile(target_path)

            with open(input_path, "rb") as source:
                ofile = OfficeFile(source)
                ofile.load_key(password="Password1234_")

                with self.assertRaises(OSError):
                    ofile.decrypt(target, verify_integrity=True, atomic=True)

            target.close()
            self.assertTrue(os.path.exists(target_path))
            self.assertEqual(os.path.getsize(target_path), 0)
            with open(target_path, "rb") as leftover:
                self.assertEqual(leftover.read(), b"")

    def test_source_position_is_rolled_back_after_failure(self):
        input_path = join(DATA_DIR, "example_password.docx")

        with open(input_path, "rb") as source:
            source.seek(17)
            ofile = OfficeFile(source)
            ofile.load_key(password="Password1234_")

            with self.assertRaises(OSError):
                ofile.decrypt(ShortWriteTarget(), atomic=True)

            self.assertEqual(source.tell(), 17)

    def test_stream_output_remains_compatible(self):
        input_path = join(DATA_DIR, "example_password.docx")
        expected_path = join(OUTPUT_DIR, "example.docx")
        output = io.BytesIO()

        with open(input_path, "rb") as source:
            ofile = OfficeFile(source)
            ofile.load_key(password="Password1234_")
            ofile.decrypt(output)

        with open(expected_path, "rb") as expected:
            self.assertEqual(output.getvalue(), expected.read())


if __name__ == "__main__":
    unittest.main()
