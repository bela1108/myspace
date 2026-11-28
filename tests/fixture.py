import struct


MODULE_BASE = 0x1000
MODULE_SIZE = 0x2800
MODULE_END = MODULE_BASE + MODULE_SIZE

# The 0x3700 segment is intentionally longer than the module.  Only the part
# below 0x3800 is covered by the module and may appear in a handoff manifest.
SEGMENTS = [
	(0x1000, 0x800, b'ALPHA_MEMORY_CONTENT'),
	(0x2000, 0x400, b'BETA_MEMORY_CONTENT'),
	(0x3000, 0x600, b'GAMMA_MEMORY_CONTENT'),
	(0x3700, 0x900, b'DELTA_MEMORY_CONTENT'),
	(0x9000, 0x100, b'OUTSIDE_SECRET_CONTENT'),
]


def _payload(marker, size):
	return (marker * ((size + len(marker) - 1) // len(marker)))[:size]


def build_demo_dump(path):
	"""Write a small but structurally valid minidump fixture."""
	module_name = 'demo.dll'
	module_name_bytes = module_name.encode('utf-16-le')

	header_size = 28
	directory_rva = header_size
	directory_size = 3 * 12
	module_rva = directory_rva + directory_size
	name_rva = module_rva + 4 + 108
	module_stream_size = 4 + 108 + 4 + len(module_name_bytes)

	module_stream = bytearray()
	module_stream += struct.pack('<I', 1)
	module_stream += struct.pack('<QIIII', MODULE_BASE, MODULE_SIZE, 0, 0x5F3759DF, name_rva)
	module_stream += b'\x00' * 84
	module_stream += struct.pack('<I', len(module_name_bytes))
	module_stream += module_name_bytes
	assert len(module_stream) == module_stream_size

	sysinfo_rva = module_rva + module_stream_size
	csd_version_rva = sysinfo_rva + 48
	csd_version = 'demo'.encode('utf-16-le')
	system_info = struct.pack(
		'<HHHBBIIIIIHH',
		9,      # PROCESSOR_ARCHITECTURE.AMD64
		6,
		0x1234,
		4,
		1,      # PRODUCT_TYPE.VER_NT_WORKSTATION
		10,
		0,
		19045,
		2,      # PLATFORM_ID.VER_PLATFORM_WIN32_NT
		csd_version_rva,
		0,
		0,
	)
	system_info += b'\x00' * 16  # ProcessorFeatures for AMD64
	assert len(system_info) == 48
	system_info += struct.pack('<I', len(csd_version)) + csd_version

	memory_rva = sysinfo_rva + len(system_info)
	memory_list_size = 4 + len(SEGMENTS) * 16
	data_rva = memory_rva + memory_list_size
	memory_stream = bytearray(struct.pack('<I', len(SEGMENTS)))
	memory_data = bytearray()
	for start, size, marker in SEGMENTS:
		payload = _payload(marker, size)
		offset = data_rva + len(memory_data)
		memory_stream += struct.pack('<QII', start, size, offset)
		memory_data += payload

	header = struct.pack('<4sHHIIIII', b'MDMP', 1, 1, 3, directory_rva, 0, 0x5F3759DF, 2)
	directories = bytearray()
	directories += struct.pack('<III', 4, len(module_stream), module_rva)       # ModuleListStream
	directories += struct.pack('<III', 5, len(memory_stream), memory_rva)       # MemoryListStream
	directories += struct.pack('<III', 7, len(system_info), sysinfo_rva)        # SystemInfoStream

	blob = header + bytes(directories) + bytes(module_stream) + system_info + bytes(memory_stream) + bytes(memory_data)
	with open(path, 'wb') as fout:
		fout.write(blob)
	return path
