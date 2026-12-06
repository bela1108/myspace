"""Synthetic AMD64 minidump builders for read_route regression tests.

The builders emit the public MINIDUMP binary structures by hand so the tests
do not depend on real crash artifacts or on the writer's header quirks.
"""

import struct

THREAD_ID = 0x1234
COLLECTION_ID = "COL-SCHED-20261207"
CASE_ID = "ds20261206-myspace-py140-070"

MODULE_NAME = "scheduler.exe"
MODULE_BASE = 0x00007FF640000000
MODULE_SIZE = 0x100000
EXCEPTION_OFFSET = 0x1234
EXCEPTION_ADDRESS = MODULE_BASE + EXCEPTION_OFFSET
CODE_SEGMENT_SIZE = 0x2000
INSTRUCTION_BYTES = bytes([
    0x48, 0x89, 0x5C, 0x24, 0x08,
    0x48, 0x89, 0x6C, 0x24, 0x10,
    0x56, 0x57, 0x41, 0x54, 0x41, 0x55,
])

STACK_START = 0x0000000000200000
STACK_SIZE = 0x10000
RSP = STACK_START + 0xFF00
RBP = RSP - 0x80
RETURN_A = MODULE_BASE + 0x1890
RETURN_B = MODULE_BASE + 0x1A00
CANARY_VALUE = 0xDEADBEEFCAFEBABE
STACK_MARKER = b"LOCALSTACK-FRAGMENT-070"

EXTERNAL_BASE = STACK_START + 0xF000
EXTERNAL_SIZE = 0x1000
EXTERNAL_SOURCE_ID = "ext-stack-01"


def make_context(rip=EXCEPTION_ADDRESS, rsp=RSP, rbp=RBP,
                 context_flags=0x0010003F, size=0x600):
    buffer = bytearray(size)
    struct.pack_into("<I", buffer, 0x30, context_flags)
    struct.pack_into("<Q", buffer, 0x98, rsp)
    struct.pack_into("<Q", buffer, 0xA0, rbp)
    struct.pack_into("<Q", buffer, 0xF8, rip)
    return bytes(buffer)


def make_code_bytes():
    buffer = bytearray(CODE_SEGMENT_SIZE)
    buffer[EXCEPTION_OFFSET:EXCEPTION_OFFSET + len(INSTRUCTION_BYTES)] = INSTRUCTION_BYTES
    return bytes(buffer)


def make_stack_bytes():
    buffer = bytearray(STACK_SIZE)
    struct.pack_into("<Q", buffer, 0xFF00, RETURN_A)
    struct.pack_into("<Q", buffer, 0xFF08, RETURN_B)
    struct.pack_into("<Q", buffer, 0xFF10, CANARY_VALUE)
    marker_offset = 0xFF20
    buffer[marker_offset:marker_offset + len(STACK_MARKER)] = STACK_MARKER
    return bytes(buffer)


def make_external_stack_bytes(stack_data=None):
    stack_data = stack_data if stack_data is not None else make_stack_bytes()
    return stack_data[0xF000:0xF000 + EXTERNAL_SIZE]


class _Layout:
    def __init__(self, directory_entries):
        self.position = 32 + 12 * directory_entries
        self.blocks = []

    def place(self, data, alignment=8):
        self.position = (self.position + alignment - 1) & ~(alignment - 1)
        rva = self.position
        self.blocks.append((rva, data))
        self.position += len(data)
        return rva


def build_minidump(include_thread_stack=True, include_memory_stack=True,
                   include_module=True, exception_context=None, thread_context=None):
    """Return a complete, parseable AMD64 minidump as bytes."""
    directory_count = 5 if include_module else 4
    layout = _Layout(directory_count)

    thread_ctx = thread_context if thread_context is not None else make_context()
    exception_ctx = exception_context if exception_context is not None else thread_ctx
    thread_ctx_rva = layout.place(thread_ctx)
    exception_ctx_rva = thread_ctx_rva if exception_ctx is thread_ctx else layout.place(exception_ctx)

    code_rva = layout.place(make_code_bytes())
    stack_data = make_stack_bytes()
    stack_rva = layout.place(stack_data)

    name_rva = None
    if include_module:
        name_utf16 = MODULE_NAME.encode("utf-16-le")
        name_rva = layout.place(struct.pack("<I", len(name_utf16)) + name_utf16)

    system_info = bytearray(40)
    struct.pack_into("<H", system_info, 0, 9)  # PROCESSOR_ARCHITECTURE.AMD64
    system_info_rva = layout.place(bytes(system_info))

    thread_record = struct.pack("<I", THREAD_ID)
    thread_record += struct.pack("<I", 0)  # SuspendCount
    thread_record += struct.pack("<I", 0)  # PriorityClass
    thread_record += struct.pack("<I", 0)  # Priority
    thread_record += struct.pack("<Q", 0x000000007E000000)  # Teb
    if include_thread_stack:
        thread_record += struct.pack("<QII", STACK_START, STACK_SIZE, stack_rva)
    else:
        thread_record += struct.pack("<QII", 0, 0, 0)
    thread_record += struct.pack("<II", len(thread_ctx), thread_ctx_rva)
    assert len(thread_record) == 48
    thread_list = struct.pack("<I", 1) + thread_record
    thread_list_rva = layout.place(thread_list)

    exception_stream = struct.pack("<II", THREAD_ID, 0)
    exception_stream += struct.pack("<II", 0xC0000005, 0)  # code = ACCESS_VIOLATION, flags
    exception_stream += struct.pack("<Q", 0)  # nested ExceptionRecord
    exception_stream += struct.pack("<Q", EXCEPTION_ADDRESS)
    exception_stream += struct.pack("<II", 2, 0)  # NumberParameters + alignment
    parameters = [0, 0x0000000012340000] + [0] * 13
    for parameter in parameters:
        exception_stream += struct.pack("<Q", parameter)
    exception_stream += struct.pack("<II", len(exception_ctx), exception_ctx_rva)
    assert len(exception_stream) == 168
    exception_rva = layout.place(exception_stream)

    memory_count = 1 + (1 if include_memory_stack else 0)
    memory_list = struct.pack("<I", memory_count)
    memory_list += struct.pack("<QII", MODULE_BASE, CODE_SEGMENT_SIZE, code_rva)
    if include_memory_stack:
        memory_list += struct.pack("<QII", STACK_START, STACK_SIZE, stack_rva)
    memory_list_rva = layout.place(memory_list)

    directories = [
        (7, len(system_info), system_info_rva),
        (3, len(thread_list), thread_list_rva),
        (6, len(exception_stream), exception_rva),
        (5, len(memory_list), memory_list_rva),
    ]
    module_list_rva = None
    if include_module:
        module_record = struct.pack("<QIIII", MODULE_BASE, MODULE_SIZE, 0, 0, name_rva)
        module_record += bytes(52)  # VS_FIXEDFILEINFO
        module_record += struct.pack("<II", 0, 0)  # CvRecord location
        module_record += struct.pack("<II", 0, 0)  # MiscRecord location
        module_record += struct.pack("<QQ", 0, 0)  # Reserved0/1
        assert len(module_record) == 108
        module_list = struct.pack("<I", 1) + module_record
        module_list_rva = layout.place(module_list)
        directories.append((4, len(module_list), module_list_rva))

    header = b"MDMP"
    header += struct.pack("<HH", 0xA793, 0)
    header += struct.pack("<IIIII", directory_count, 32, 0, 0, 0)
    header += struct.pack("<I", 0)  # high DWORD of ULONG64 Flags
    assert len(header) == 32

    output = bytearray(layout.position)
    output[0:32] = header
    directory_blob = b"".join(struct.pack("<III", stream_type, size, rva)
                              for stream_type, size, rva in directories)
    output[32:32 + len(directory_blob)] = directory_blob
    for rva, data in layout.blocks:
        output[rva:rva + len(data)] = data
    return bytes(output)
