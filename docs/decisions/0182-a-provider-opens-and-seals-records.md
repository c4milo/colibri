# Decision 182: A provider opens and seals records in the caller's storage

[All decisions](../decisions.md) · Section: [The h2 connection](../decisions.md#the-h2-connection)

Ruled by the owner on 2026-12-01 (design §8 step 89). chapulin v0.11.0 opens a record where it
lies and seals plaintext where the caller wrote it (chapulin's decisions 247 to 251). Step 87 kept
the vtable of decision 8, so `tls.record` copies each record twice and each plaintext once more.
It amends decision 8, which fixes the vtable's list, and decisions 167 and 176, which give each
TLS session over TCP a buffer for its sealed records. The owner ruled three points.

1. **A record opens in the caller's input.** `decrypt_record(context, input, plaintext)` takes
   `input` as `[]u8`. The provider opens the record where it lies and copies its plaintext into
   `plaintext`, so a record costs one copy and not three. The bytes of a record that opened are
   the caller's to drop, and they hold no ciphertext after the call. A record that `plaintext`
   cannot hold stays as it was, with `error.NoSpaceLeft`, as before. `h2.Connection.decrypt` and
   `h11.Connection.decrypt` take `[]u8` too. The engine's `receive` and the pool's already pass
   mutable bytes, so a program sees no change.
2. **A record is sealed where the caller wrote its plaintext.** The caller writes the plaintext
   at `output[record_header_len..]`, where `record_header_len` is RFC 9846 §5.1's five bytes, and
   calls `encrypt_record(context, output, plaintext_len)`. The provider seals it there, in the
   records `writable_len(output.len)` counts, all of them or none. It returns the bytes the
   records take from `output[0]`. A KeyUpdate the provider has to send goes in front of them (RFC
   9846 §4.7.3), and the provider moves the records to make space. `writable_len` already keeps
   that space. After a failure, h2's and h11's `encrypt` write only the alert the provider has to
   send, as before.
   - `encrypt_parts` stays as decision 139 has it. The provider copies the head and the data to
     `output[record_header_len..]` and seals them there, as it does now. The data comes from the
     program's memory, so one copy is needed either way.
   - The server's h2 and h11 write their frames and heads into `Connection.output`, after the
     records there and five bytes past them. `internal.space` gives them only the plaintext whose
     records still fit, with a KeyUpdate's record kept free: a record the peer sends before the
     seal may give the provider one to send. `output_stream` seals that run where it lies and
     returns the records from `Connection.output`, as it returns the bytes of a cleartext
     connection. So a TLS session over TCP holds no `sealed` buffer, and decision 176's second
     buffer goes. A send that takes the records frees their space, as a cleartext send does.
   - The client's `send` copies its plaintext into the socket's output at `record_header_len`
     and seals it there, and `seal_content` copies the program's content there. These are the
     copies the provider made before, so the client's count of copies does not change.
3. **The handshake buffer stays in each session.** `tls.record.Client` and `tls.record.Server`
   keep `receive_buffer`, `receive_len` bytes. chapulin reads the handshake there, and the
   session reads nothing there once the handshake completes.

chapulin's `input_end` stays out of the vtable. It fails a session whose input ends with no
`close_notify` (RFC 9846 §6.1). h11 already ends a body that runs until the close only after the
peer's `close_notify` (RFC 9112 §9.8), and a server's close wipes its session at once. So the
call would change nothing that a program sees. The owner ruled for it first, on a report that
the client ended such a body whole, and dropped it once that report proved wrong.

## The alternatives refused

- **Open in place and parse there.** h2 and h11 read a frame or a head from the record where it
  lies, and copy into `plain_in` only one that spans two records. Most records then cost no
  copy, but both protocol readers change much more.
- **Leave the seal as it was.** One copy into the output stays on each seal. The server keeps a
  buffer of `output_len` bytes for each TLS session, and its h2 and h11 bytes take two copies.
- **Lend handshake buffers from a pool.** The engine and the client's pool lend one buffer to
  each handshake in flight. `tls.record.Server` drops to about 7,400 bytes, but a connection
  waits when every buffer is lent, and the pool adds a named limit and options.

## Cost

- Every implementation of the vtable changes: `tls.record`, the simulator's null provider and the
  plain providers of the tests. No program implements it, since decision 94.
- `decrypt_record` and `encrypt_record` change their parameters, and so do
  `h2.Connection.decrypt`, `h2.Connection.encrypt`, `h11.Connection.decrypt` and
  `h11.Connection.encrypt`. Design §8 step 89 lists each one.
- The server's space for h2 and h11 over TLS is smaller than its output by the records' headers
  and tags, and by the records a send has not taken. In cleartext those records already take
  space the same way.
