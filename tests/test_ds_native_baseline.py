"""One safe .resources value, generated without .NET or external samples."""
import struct
from dnfile.resource import ResourceSet, InternalResource

def test_native_int_resource():
    name='Count'
    encoded=name.encode('utf-16-le')
    hash_value=5381
    for char in name:
        hash_value=((hash_value*33)^ord(char))&0xffffffff
    names=bytes([len(encoded)])+encoded+struct.pack('<I',0)
    header=struct.pack('<6I',0xbeefcace,1,0,2,1,0)
    index=struct.pack('<3I',hash_value,0,36+len(names))
    raw=header+index+names+b'\x08'+struct.pack('<i',42)
    resource=ResourceSet(raw,InternalResource('sample.resources',public=True))
    assert resource.valid()
    resource.parse()
    assert [(entry.name,entry.type_name,entry.value) for entry in resource.entries]==[('Count','System.Int32',42)]
