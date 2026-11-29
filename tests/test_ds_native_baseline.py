"""Small native baseline; no Git LFS or mounted image required."""
from io import BytesIO
import struct
from dissect.fat.fat import FATFS

def test_native_fat12_file():
    image=bytearray(8*512)
    image[:3]=b'\xeb\x3c\x90'
    image[3:11]=b'DSLOCAL '
    struct.pack_into('<HBHBHHBHHHII',image,11,512,1,1,1,16,8,0xf8,1,1,1,0,0)
    image[36:39]=b'\x80\x00\x29'
    image[43:54]=b'DS BASELINE'
    image[54:62]=b'FAT12   '
    image[510:512]=b'\x55\xaa'
    image[512:518]=b'\xf8\xff\xff\xff\x0f\x00'
    image[1024:1035]=b'EVIDENCEBIN'
    image[1035]=0x20
    struct.pack_into('<H',image,1024+26,2)
    struct.pack_into('<I',image,1024+28,5)
    image[1536:1541]=b'hello'
    fs=FATFS(BytesIO(image))
    assert list(fs.fat.chain(2))==[2]
    entry=fs.get('EVIDENCE.BIN')
    assert entry.size==5
    stream=entry.open()
    assert stream.read()==b'hello'
    stream.seek(1)
    assert stream.read(2)==b'el'
