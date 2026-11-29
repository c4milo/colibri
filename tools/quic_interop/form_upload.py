"""An aioquic h3 client that posts a file as the one part of a multipart/form-data body, and prints
the response's status and body. tools/large_uploads.sh runs it against colibri's h3 server in its
`routes=forms` mode (design §8 step 82).

    form_upload.py <host> <port> <ca-bundle> <server-name> <path> <file> <file name>

It writes the delimiter and the head itself, sends the file a piece at a time, and holds no more
than BUFFER_LEN_MAX bytes that the server did not acknowledge. So a file of 5 GiB passes through it
in bounded memory. It exits 0 when the response arrived, whatever its status.
"""

import asyncio
import contextlib
import os
import secrets
import socket
import sys

from aioquic.asyncio import QuicConnectionProtocol
from aioquic.h3.connection import H3_ALPN, H3Connection
from aioquic.h3.events import DataReceived, HeadersReceived
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.connection import QuicConnection
from aioquic.quic.events import ConnectionTerminated

# The bytes of the file one read takes, and the bytes the client holds that the server did not
# acknowledge before it sends more.
PIECE_LEN = 1 << 20
BUFFER_LEN_MAX = 8 << 20
# How long the client waits for the server's acknowledgments before it looks again.
DRAIN_WAIT_SECONDS = 0.001
# The bytes of random data that name the boundary, which RFC 2046 §5.1.1 allows up to 70 characters.
BOUNDARY_RANDOM_LEN = 16
# How long the whole upload may take.
UPLOAD_SECONDS_MAX = 3600


class Client(QuicConnectionProtocol):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.h3 = H3Connection(self._quic)
        self.status = None
        self.body = bytearray()
        self.done = asyncio.get_running_loop().create_future()

    def quic_event_received(self, event):
        if isinstance(event, ConnectionTerminated):
            if not self.done.done():
                self.done.set_exception(RuntimeError(f"connection closed: {event.reason_phrase}"))
            return
        for h3_event in self.h3.handle_event(event):
            self.h3_event_received(h3_event)

    def h3_event_received(self, h3_event):
        if isinstance(h3_event, HeadersReceived):
            self.status = dict(h3_event.headers).get(b":status")
            if h3_event.stream_ended and not self.done.done():
                self.done.set_result(None)
        elif isinstance(h3_event, DataReceived):
            self.body.extend(h3_event.data)
            if h3_event.stream_ended and not self.done.done():
                self.done.set_result(None)

    def unacknowledged_len(self, stream_id):
        """The bytes the stream holds that the server did not acknowledge yet."""
        sender = self._quic._streams[stream_id].sender
        return sender._buffer_stop - sender._buffer_start

    async def drain(self, stream_id):
        while self.unacknowledged_len(stream_id) > BUFFER_LEN_MAX:
            if self.done.done():
                return
            await asyncio.sleep(DRAIN_WAIT_SECONDS)


@contextlib.asynccontextmanager
async def connect_ipv4(host, port, configuration):
    """aioquic's `connect` over an IPv4 socket. aioquic 1.3.0's own opens an IPv6 socket, which a
    host with no IPv6 refuses."""
    loop = asyncio.get_running_loop()
    connection = QuicConnection(configuration=configuration)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("0.0.0.0", 0))
    transport, protocol = await loop.create_datagram_endpoint(lambda: Client(connection), sock=sock)
    try:
        protocol.connect((host, port))
        await protocol.wait_connected()
        yield protocol
    finally:
        protocol.close()
        await protocol.wait_closed()
        transport.close()


def form_parts(file_name, file_len):
    """The delimiter and head before the file, and the close delimiter after it (RFC 7578 §4)."""
    boundary = "aioquic-" + secrets.token_hex(BOUNDARY_RANDOM_LEN)
    head = (
        f"--{boundary}\r\n"
        f'Content-Disposition: form-data; name="file"; filename="{file_name}"\r\n'
        "Content-Type: application/octet-stream\r\n\r\n"
    ).encode()
    tail = f"\r\n--{boundary}--\r\n".encode()
    content_type = f"multipart/form-data; boundary={boundary}".encode()
    return head, tail, content_type, len(head) + file_len + len(tail)


async def send_file(client, stream_id, path):
    with open(path, "rb") as file:
        while not client.done.done():
            piece = file.read(PIECE_LEN)
            if not piece:
                return
            client.h3.send_data(stream_id, piece, end_stream=False)
            client.transmit()
            await client.drain(stream_id)


async def run(arguments):
    host, port, bundle, server_name, path, file_path, file_name = arguments
    head, tail, content_type, body_len = form_parts(file_name, os.path.getsize(file_path))
    configuration = QuicConfiguration(is_client=True, alpn_protocols=H3_ALPN, server_name=server_name)
    configuration.load_verify_locations(bundle)
    async with connect_ipv4(host, int(port), configuration) as client:
        stream_id = client._quic.get_next_available_stream_id()
        headers = [
            (b":method", b"POST"),
            (b":scheme", b"https"),
            (b":authority", server_name.encode()),
            (b":path", path.encode()),
            (b"content-type", content_type),
            (b"content-length", str(body_len).encode()),
        ]
        client.h3.send_headers(stream_id, headers, end_stream=False)
        client.h3.send_data(stream_id, head, end_stream=False)
        await send_file(client, stream_id, file_path)
        if not client.done.done():
            client.h3.send_data(stream_id, tail, end_stream=True)
            client.transmit()
        await asyncio.wait_for(client.done, UPLOAD_SECONDS_MAX)
        client.close()
        return client.status, bytes(client.body)


def main():
    status, body = asyncio.run(run(sys.argv[1:]))
    print(f"status {status.decode() if status else 'none'}")
    sys.stdout.write(body.decode(errors="replace"))
    sys.stdout.flush()


if __name__ == "__main__":
    main()
