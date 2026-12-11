import json
from io import BytesIO
from unittest import TestCase

from json_stream import load, load_many, to_standard_types
from json_stream.tokenizer import JSONStreamParseError


def chunk_bytes(data, chunk_size):
    for start in range(0, len(data), chunk_size):
        yield data[start:start + chunk_size]


def parse_source(source):
    return to_standard_types(load(source))


def failure_info(data, chunks=None):
    source = BytesIO(data) if chunks is None else iter(chunks)
    try:
        parse_source(source)
    except JSONStreamParseError as error:
        return error.category, error.byte_range
    raise AssertionError("Expected a JSONStreamParseError")


def annotation_payload(anomaly_index):
    records = []
    for index in range(1600):
        label = "设备名称{:04d}".format(index)
        if index == anomaly_index:
            record = '{"device_name":"异常设备\t' + "{:04d}".format(index) + '"}'
        else:
            record = json.dumps({"device_name": label}, ensure_ascii=False)
        records.append(record)
    return ("[" + ",".join(records) + "]").encode("utf-8")


class TestControlCharacterParity(TestCase):
    def test_raw_c0_controls_match_standard_json(self):
        for code_point in range(0x20):
            data = ('["a' + chr(code_point) + 'b"]').encode("utf-8")
            with self.subTest(code_point=code_point):
                with self.assertRaises(json.JSONDecodeError) as json_error:
                    json.loads(data)

                category, byte_range = failure_info(data)
                self.assertEqual(category, "unescaped_control_character")
                self.assertEqual(byte_range, (json_error.exception.pos,
                                               json_error.exception.pos + 1))

    def test_escaped_controls_restore_original_value(self):
        payload = rb'{"device":"a\tb\n\r\b\f\"\\/"}'
        expected = json.loads(payload)
        actual = parse_source(BytesIO(payload))
        self.assertEqual(actual, expected)
        self.assertEqual(
            actual["device"],
            "a\tb\n\r\b\f\"\\/",
        )

    def test_raw_non_ascii_characters_are_valid(self):
        payload = '{"device":"设备名称-音卸-𝄞"}'.encode("utf-8")
        self.assertEqual(parse_source(BytesIO(payload)), json.loads(payload))


class TestSegmentedBoundaryParity(TestCase):
    def test_failure_category_and_range_invariant_to_cut(self):
        documents = (
            b'{"device":"\xe8\xae\xbe\xe5\xa4\x87\tX"}',
            rb'{"device":"x\q"}',
        )
        for data in documents:
            with self.subTest(data=data):
                direct = failure_info(data)

                for cut in range(1, len(data)):
                    chunks = [data[:cut], data[cut:]]
                    self.assertEqual(failure_info(data, chunks), direct)

                for chunk_size in (1, 2, 3, 5, 8, 13, 64):
                    chunks = list(chunk_bytes(data, chunk_size))
                    self.assertEqual(failure_info(data, chunks), direct)

    def test_control_range_uses_utf8_byte_coordinates(self):
        data = b'[{"device":"\xe8\xae\xbe\xe5\xa4\x87\tX"}]'
        tab_position = data.index(b"\t")
        with self.assertRaises(json.JSONDecodeError) as json_error:
            json.loads(data)
        category, byte_range = failure_info(data)
        self.assertEqual(category, "unescaped_control_character")
        self.assertEqual(byte_range, (tab_position, tab_position + 1))
        self.assertEqual(json_error.exception.pos, data.decode("utf-8").index("\t"))

    def test_previous_record_is_delivered_before_incomplete_record(self):
        first = b'{"device":"\xe8\xae\xbe\xe5\xa4\x87"}'
        second = b'{"device":"\xe5\xb0\xbe\xe5\xa4\x87'
        payload = first + b"\n" + second

        reader = load_many(BytesIO(payload), persistent=True)
        previous = to_standard_types(next(reader))
        self.assertEqual(previous, {"device": "设备"})

        with self.assertRaises(JSONStreamParseError) as error_context:
            incomplete = next(reader)
            to_standard_types(incomplete)

        error = error_context.exception
        self.assertEqual(error.category, "unterminated_string")
        expected_start = payload.index(b'"\xe5\xb0\xbe')
        self.assertEqual(error.byte_range, (expected_start, len(payload)))

    def test_previous_array_item_is_delivered_before_incomplete_string(self):
        payload = b'["\xe8\xae\xbe\xe5\xa4\x87", "incomplete'
        labels = iter(load(BytesIO(payload)))
        self.assertEqual(next(labels), "设备")

        with self.assertRaises(JSONStreamParseError) as error_context:
            list(labels)

        self.assertEqual(error_context.exception.category, "unterminated_string")


class Test1600NonAsciiLabelReplay(TestCase):
    def test_anomaly_at_first_and_last_item(self):
        for anomaly_index in (0, 1599):
            with self.subTest(anomaly_index=anomaly_index):
                invalid_payload = annotation_payload(anomaly_index)
                tab_position = invalid_payload.index(b"\t")

                with self.assertRaises(json.JSONDecodeError) as json_error:
                    json.loads(invalid_payload)
                self.assertEqual(
                    json_error.exception.pos,
                    invalid_payload.decode("utf-8").index("\t"),
                )

                for chunk_size in (1, 37, 4096):
                    delivered = []
                    stream = load(chunk_bytes(invalid_payload, chunk_size))
                    with self.assertRaises(JSONStreamParseError) as error_context:
                        for record in stream:
                            delivered.append(to_standard_types(record))

                    error = error_context.exception
                    self.assertEqual(error.category, "unescaped_control_character")
                    self.assertEqual(error.byte_range, (tab_position, tab_position + 1))
                    self.assertEqual(len(delivered), anomaly_index)

                valid_payload = invalid_payload.replace(b"\t", b"\\t")
                expected = json.loads(valid_payload)
                for chunk_size in (1, 37, 4096):
                    actual = parse_source(chunk_bytes(valid_payload, chunk_size))
                    self.assertEqual(actual, expected)
                    self.assertEqual(len(actual), 1600)
                    self.assertTrue(all(
                        any(ord(character) > 127 for character in record["device_name"])
                        for record in actual
                    ))
                    expected_tab_name = "异常设备\t{:04d}".format(anomaly_index)
                    self.assertEqual(actual[anomaly_index]["device_name"], expected_tab_name)
