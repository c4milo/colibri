"""A server of Python's websockets library that colibri's WebSocket client runs against (design §8
step 127). tools/websocket_interop.sh starts it, and then the test-only client's `--websocket`
mode.

    echo_server.py <ws | wss> <mode> [<identity-prefix>]

It binds a port that the kernel chooses, and prints "listening on port <port>". Each message
comes back with its kind: one of more than 1,000 bytes in three frames, and each of them
compressed when the handshake agreed permessage-deflate. The text "ping me" gets a Ping, and
after its Pong the text "ponged". The path /close gets a Close frame with the status code 1001 in
place of its first echo. When a tunnel ends, the server prints one line: its path, the messages
it read, the window of its compressor, and the status code and the reason of the client's Close
frame.

The modes:

- `deflate` agrees permessage-deflate as the library does, with `server_max_window_bits=12`
  (RFC 7692 §7.1.2.1), and selects the subprotocol that the client offers.
- `plain` agrees no extension and selects no subprotocol.
- `window` agrees permessage-deflate with `server_max_window_bits=10`.
- `masked` speaks no websockets library: after the 101 it sends a frame with a mask, which a
  client must refuse (RFC 6455 §5.1), and prints the status code of the client's Close frame.
"""
import asyncio
import base64
import hashlib
import ssl
import sys

from websockets.asyncio.server import serve
from websockets.extensions.permessage_deflate import ServerPerMessageDeflateFactory

# What the test-only client names (src/testing/client/websocket_tunnel.zig).
SUBPROTOCOL = "colibri.echo"
PING_REQUEST = "ping me"
PING_PAYLOAD = b"python"
PONGED_MESSAGE = "ponged"
GOING_AWAY_REASON = "going away"
# An echo of more bytes goes in three frames (RFC 6455 §5.4).
FRAGMENT_LEN_MIN = 1000
# Seconds the server waits for a Pong, and for the bytes of the `masked` mode's client.
WAIT_SECONDS = 30
# RFC 6455 §1.3: the GUID that Sec-WebSocket-Accept hashes after the key.
ACCEPT_GUID = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
# RFC 6455 §5.2: a text frame with FIN, a Close frame with FIN, the mask bit, and the mask's bytes.
TEXT_FRAME = 0x81
CLOSE_OPCODE = 0x8
MASK_BIT = 0x80
MASK_LEN = 4
# RFC 6455 §5.2: the lengths that say the payload's length follows in 2 or in 8 bytes.
LENGTH_16 = 126
LENGTH_64 = 127


async def echo(tunnel):
    path = tunnel.request.path
    messages = 0
    async for message in tunnel:
        messages += 1
        if path == "/close":
            await tunnel.close(1001, GOING_AWAY_REASON)
            break
        if message == PING_REQUEST:
            await asyncio.wait_for(await tunnel.ping(PING_PAYLOAD), WAIT_SECONDS)
            await tunnel.send(PONGED_MESSAGE)
        elif len(message) > FRAGMENT_LEN_MIN:
            third = len(message) // 3
            await tunnel.send([message[:third], message[third : 2 * third], message[2 * third :]])
        else:
            await tunnel.send(message)
    await tunnel.wait_closed()
    # The window of the server's compressor, in bits, when the handshake agreed the extension.
    window = [extension.local_max_window_bits for extension in tunnel.protocol.extensions] or "none"
    print(f"tunnel: path={path} messages={messages} window={window} close={tunnel.close_code} reason={tunnel.close_reason}", flush=True)


def options_of(mode):
    if mode == "plain":
        return {"compression": None}
    if mode == "window":
        small = ServerPerMessageDeflateFactory(server_max_window_bits=10)
        return {"compression": None, "extensions": [small], "subprotocols": [SUBPROTOCOL]}
    return {"subprotocols": [SUBPROTOCOL]}


def frames_of(data):
    """Yields the opcode and the payload of each frame a client wrote: each one has a mask."""
    offset = 0
    while offset + 2 <= len(data):
        opcode = data[offset] & 0x0F
        length = data[offset + 1] & ~MASK_BIT
        offset += 2
        if length == LENGTH_16:
            length = int.from_bytes(data[offset : offset + 2], "big")
            offset += 2
        elif length == LENGTH_64:
            length = int.from_bytes(data[offset : offset + 8], "big")
            offset += 8
        mask = data[offset : offset + MASK_LEN]
        offset += MASK_LEN
        payload = bytes(byte ^ mask[index % MASK_LEN] for index, byte in enumerate(data[offset : offset + length]))
        offset += length
        yield opcode, payload


async def masked(reader, writer):
    head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), WAIT_SECONDS)
    key = next(line.split(b":", 1)[1].strip() for line in head.split(b"\r\n") if line.lower().startswith(b"sec-websocket-key:"))
    accept = base64.b64encode(hashlib.sha1(key + ACCEPT_GUID).digest())
    writer.write(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + accept + b"\r\n\r\n")
    # RFC 6455 §5.1: a server MUST NOT mask a frame. This one has a mask of zeros.
    writer.write(bytes([TEXT_FRAME, MASK_BIT | 2]) + bytes(MASK_LEN) + b"hi")
    await writer.drain()
    data = await asyncio.wait_for(reader.read(), WAIT_SECONDS)
    codes = [int.from_bytes(payload[:2], "big") for opcode, payload in frames_of(data) if opcode == CLOSE_OPCODE]
    print(f"tunnel: masked close={codes}", flush=True)
    writer.close()


async def run(scheme, mode, prefix):
    context = None
    if scheme == "wss":
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(f"{prefix}.chain.pem", f"{prefix}.key.pem")
        context.set_alpn_protocols(["http/1.1"])
    if mode == "masked":
        server = await asyncio.start_server(masked, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
    else:
        server = await serve(echo, "127.0.0.1", 0, ssl=context, ping_interval=None, max_size=None, **options_of(mode))
        port = server.sockets[0].getsockname()[1]
    print(f"listening on port {port}", flush=True)
    await server.serve_forever()


def main():
    modes = ("deflate", "plain", "window", "masked")
    if len(sys.argv) not in (3, 4) or sys.argv[1] not in ("ws", "wss") or sys.argv[2] not in modes:
        print(__doc__, file=sys.stderr)
        return 2
    prefix = sys.argv[3] if len(sys.argv) == 4 else None
    asyncio.run(run(sys.argv[1], sys.argv[2], prefix))
    return 0


if __name__ == "__main__":
    sys.exit(main())
