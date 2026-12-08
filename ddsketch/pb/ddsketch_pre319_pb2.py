# -*- coding: utf-8 -*-
# Generated compatibility protocol buffer code for protobuf < 3.19.
# Source: ddsketch.proto
from google.protobuf import descriptor as _descriptor
from google.protobuf import descriptor_pool as _descriptor_pool
from google.protobuf import message as _message
from google.protobuf import reflection as _reflection
from google.protobuf import symbol_database as _symbol_database

_sym_db = _symbol_database.Default()

DESCRIPTOR = _descriptor_pool.Default().AddSerializedFile(b'\n\x0eddsketch.proto"\x98\x01\n\x08DDSketch\x12\x1e\n\x07mapping\x18\x01 \x01(\x0b2\r.IndexMapping\x12\x1e\n\x0epositiveValues\x18\x02 \x01(\x0b2\x06.Store\x12\x1e\n\x0enegativeValues\x18\x03 \x01(\x0b2\x06.Store\x12\x11\n\tzeroCount\x18\x04 \x01(\x01\x12\x19\n\x07summary\x18\x05 \x01(\x0b2\x08.Summary"\xa7\x01\n\x0cIndexMapping\x12\r\n\x05gamma\x18\x01 \x01(\x01\x12\x13\n\x0bindexOffset\x18\x02 \x01(\x01\x122\n\rinterpolation\x18\x03 \x01(\x0e2\x1b.IndexMapping.Interpolation"?\n\rInterpolation\x12\x08\n\x04NONE\x10\x00\x12\n\n\x06LINEAR\x10\x01\x12\r\n\tQUADRATIC\x10\x02\x12\t\n\x05CUBIC\x10\x03"\xa6\x01\n\x05Store\x12(\n\tbinCounts\x18\x01 \x03(\x0b2\x15.Store.BinCountsEntry\x12\x1f\n\x13contiguousBinCounts\x18\x02 \x03(\x01B\x02\x10\x01\x12 \n\x18contiguousBinIndexOffset\x18\x03 \x01(\x11\x1a0\n\x0eBinCountsEntry\x12\x0b\n\x03key\x18\x01 \x01(\x11\x12\r\n\x05value\x18\x02 \x01(\x01:\x028\x01"c\n\x07Summary\x12\r\n\x05count\x18\x01 \x01(\x01\x12\x0b\n\x03sum\x18\x02 \x01(\x01\x12\x0b\n\x03min\x18\x03 \x01(\x01\x12\x0b\n\x03max\x18\x04 \x01(\x01\x12"\n\x08evidence\x18\x05 \x01(\x0b2\x10.SummaryEvidence"\x82\x02\n\x0fSummaryEvidence\x12\'\n\x06status\x18\x01 \x01(\x0e2\x17.SummaryEvidence.Status\x12\x16\n\x0ecount_verified\x18\x02 \x01(\x08\x12\x14\n\x0csum_verified\x18\x03 \x01(\x08\x12\x15\n\rmean_verified\x18\x04 \x01(\x08\x12\x14\n\x0cmin_verified\x18\x05 \x01(\x08\x12\x14\n\x0cmax_verified\x18\x06 \x01(\x08\x12\x16\n\x0everified_count\x18\x07 \x01(\x01"=\n\x06Status\x12\x0b\n\x07UNKNOWN\x10\x00\x12\x0c\n\x08COMPLETE\x10\x01\x12\x0b\n\x07PARTIAL\x10\x02\x12\x0b\n\x07MISSING\x10\x03b\x06proto3')

_DDSKETCH = DESCRIPTOR.message_types_by_name["DDSketch"]
_SUMMARY = DESCRIPTOR.message_types_by_name["Summary"]
_SUMMARY_EVIDENCE = DESCRIPTOR.message_types_by_name["SummaryEvidence"]
_INDEXMAPPING = DESCRIPTOR.message_types_by_name["IndexMapping"]
_STORE = DESCRIPTOR.message_types_by_name["Store"]
_STORE_BINCOUNTSENTRY = _STORE.nested_types_by_name["BinCountsEntry"]
_INDEXMAPPING_INTERPOLATION = _INDEXMAPPING.enum_types_by_name["Interpolation"]

DDSketch = _reflection.GeneratedProtocolMessageType("DDSketch", (_message.Message,), {
    "DESCRIPTOR": _DDSKETCH,
    "__module__": "ddsketch_pre319_pb2",
})
_sym_db.RegisterMessage(DDSketch)

Summary = _reflection.GeneratedProtocolMessageType("Summary", (_message.Message,), {
    "DESCRIPTOR": _SUMMARY,
    "__module__": "ddsketch_pre319_pb2",
})
_sym_db.RegisterMessage(Summary)

SummaryEvidence = _reflection.GeneratedProtocolMessageType("SummaryEvidence", (_message.Message,), {
    "DESCRIPTOR": _SUMMARY_EVIDENCE,
    "__module__": "ddsketch_pre319_pb2",
})
_sym_db.RegisterMessage(SummaryEvidence)

IndexMapping = _reflection.GeneratedProtocolMessageType("IndexMapping", (_message.Message,), {
    "DESCRIPTOR": _INDEXMAPPING,
    "__module__": "ddsketch_pre319_pb2",
})
_sym_db.RegisterMessage(IndexMapping)

Store = _reflection.GeneratedProtocolMessageType("Store", (_message.Message,), {
    "BinCountsEntry": _reflection.GeneratedProtocolMessageType("BinCountsEntry", (_message.Message,), {
        "DESCRIPTOR": _STORE_BINCOUNTSENTRY,
        "__module__": "ddsketch_pre319_pb2",
    }),
    "DESCRIPTOR": _STORE,
    "__module__": "ddsketch_pre319_pb2",
})
_sym_db.RegisterMessage(Store)
_sym_db.RegisterMessage(Store.BinCountsEntry)

if _descriptor._USE_C_DESCRIPTORS == False:
    DESCRIPTOR._options = None
    _STORE_BINCOUNTSENTRY._options = None
    _STORE.fields_by_name["contiguousBinCounts"]._options = None
