# Payload testimony

`repr(packet)` shows an empty `data` attribute for two very different records:

- the protocol header declares no payload (a complete, empty payload);
- the header declares a payload, but the capture stopped before any of it was
  stored.

`dpkt.testimony` keeps those facts separate.  It records where every parsed
header field came from, how many bytes are actually present in the record, and
which conclusions can only be made from a header declaration.

```python
import dpkt

view = dpkt.testimony(frame_bytes)          # Ethernet is the default link type
view = dpkt.ethernet.Ethernet(frame_bytes).testimony()

print(view)
print(view.review_table())

ip = view.layer('IP')
print(ip.payload_status)       # no_payload or payload_not_captured
print(ip.declared_payload)     # from IP.len
print(ip.captured_payload)     # measured from record bytes
print(ip.field_sources['len'].source)
```

For pcap/pcapng files, `Reader.records()` exposes each packet together with its
`captured_len` and `wire_len`.  `Reader.testimony()` consumes one record and
returns its testimony view.

The review table has separate `payload_absent` and `payload_not_captured`
columns.  A record where `IP.len == IHL` is marked `no_payload` and is supported
by both the declaration and the captured bytes.  A record with only the IP
header but a larger `IP.len` is marked `payload_not_captured` and its missing
payload length is marked `declared_only`.
