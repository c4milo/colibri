"""A client of Python's websockets library that judges colibri's WebSocket server (design §8 step
127). tools/websocket_interop.sh runs it against the test-only server's `--routes websocket` mode.

    client_cases.py <ws | wss> <port> [<ca-bundle>]

Each case prints one line once it holds. After the cases the client prints, for each tunnel that
it opened, the line that the server's log must hold for it, after "server: ". The script compares
those lines with the log. The client exits 0 when each case holds, and 1 otherwise.

The cases: the handshakes that the server refuses, the subprotocol, each offer of
permessage-deflate (RFC 7692 §7.1), text and binary messages at each length of a frame's header
(RFC 6455 §5.2), fragmented messages, Pings in both directions, each way to close, and the status
code of each failure (RFC 6455 §7.4.1).
"""
import asyncio
import base64
import http.client
import os
import socket
import ssl
import sys

from websockets.asyncio.client import connect
from websockets.exceptions import ConnectionClosed
from websockets.extensions.permessage_deflate import ClientPerMessageDeflateFactory

# What the test-only server names (src/testing/server/server_websocket.zig, src/testing/constants.zig).
SUBPROTOCOL = "colibri.echo"
PONG_MESSAGE = "pong"
GOING_AWAY_REASON = "going away"
MESSAGE_LEN_MAX = 70_000
# The response value of an agreed permessage-deflate: colibri names both context takeover
# parameters (decision 191 ruling 3).
AGREED = "permessage-deflate; server_no_context_takeover; client_no_context_takeover"
# The lengths of a frame's header change at 126 and at 65,536 bytes (RFC 6455 §5.2). The route
# compresses an echo of 64 bytes or more, and writes one of more than 16,384 bytes in several
# frames. It inflates a compressed message 4,096 bytes at a time.
LENGTHS = (0, 1, 63, 64, 125, 126, 127, 4096, 4097, 16_384, 16_385, 65_535, 65_536, MESSAGE_LEN_MAX)
# Seconds one case may take. Each takes far less, so a case that reaches the bound stalled.
CASE_SECONDS = 30
# RFC 6455 §7.4.1: the status codes of the failures.
PROTOCOL_ERROR = 1002
INVALID_PAYLOAD = 1007
MESSAGE_TOO_BIG = 1009
# RFC 6455 §5.2: the opcodes of a text frame and of a Close frame, with FIN, and the mask bit.
TEXT_FRAME = 0x81
CLOSE_FRAME = 0x88
MASK_BIT = 0x80

# The lines the server's log must hold, one for each tunnel this client opened.
server_lines = []


class Target:
    """Where the server listens, and how the client trusts it."""

    def __init__(self, scheme, port, bundle):
        self.scheme = scheme
        self.port = port
        self.context = ssl.create_default_context(cafile=bundle) if scheme == "wss" else None

    def url(self, path):
        return f"{self.scheme}://localhost:{self.port}{path}"

    def open(self, path, **options):
        return connect(self.url(path), ssl=self.context, ping_interval=None, max_size=None, **options)

    def http(self):
        if self.context is None:
            return http.client.HTTPConnection("localhost", self.port, timeout=CASE_SECONDS)
        return http.client.HTTPSConnection("localhost", self.port, timeout=CASE_SECONDS, context=self.context)

    def socket(self):
        plain = socket.create_connection(("localhost", self.port), timeout=CASE_SECONDS)
        if self.context is None:
            return plain
        return self.context.wrap_socket(plain, server_hostname="localhost")


def tunnel_ended(route, clean, code, failure):
    """Records the line the server's log must hold for a tunnel that ended."""
    clean_text = "true" if clean else "false"
    server_lines.append(f"websocket {route} clean={clean_text} code={code} failure={failure}")


def require(condition, text):
    if not condition:
        raise AssertionError(text)


def text_of(length):
    return ("colibri " * (length // 8 + 1))[:length]


def bytes_of(length):
    return bytes(index % 251 for index in range(length))


def upgrade_headers(version="13", key=None):
    key = key or base64.b64encode(os.urandom(16)).decode()
    return {"Connection": "Upgrade", "Upgrade": "websocket", "Sec-WebSocket-Version": version, "Sec-WebSocket-Key": key}


def refused(target, path, headers):
    connection = target.http()
    try:
        connection.request("GET", path, headers=headers)
        response = connection.getresponse()
        response.read()
        return response
    finally:
        connection.close()


async def case_refusals(target):
    # RFC 9110 §15.5.22: a GET that asks no upgrade.
    require(refused(target, "/echo", {}).status == 426, "a GET with no upgrade did not get 426")
    # RFC 6455 §4.2.2 item 4: another version gets 426 and the version the server speaks.
    other = refused(target, "/echo", upgrade_headers(version="8"))
    require(other.status == 426, f"version 8 got {other.status}, not 426")
    require(other.getheader("Sec-WebSocket-Version") == "13", "the 426 does not name version 13")
    # RFC 6455 §4.2.1 item 5: a key that is not 16 bytes in base64.
    short = refused(target, "/echo", upgrade_headers(key="c2hvcnQ="))
    require(short.status == 400, f"a short key got {short.status}, not 400")
    require(refused(target, "/nothing", upgrade_headers()).status == 404, "an unknown path did not get 404")


async def closed_normally(target, path, check, **options):
    """Opens a tunnel, runs `check` on it, and closes it with 1000 from the client."""
    async with target.open(path, **options) as tunnel:
        await check(tunnel)
    require(tunnel.close_code == 1000, f"the server answered the Close with {tunnel.close_code}")
    tunnel_ended(path[1:], True, 1000, "none")


async def case_handshake(target):
    async def selected(tunnel):
        require(tunnel.subprotocol == SUBPROTOCOL, f"the server selected {tunnel.subprotocol}")
        require(tunnel.response.headers.get("Sec-WebSocket-Extensions") == AGREED, "the default offer was not agreed")

    async def plain(tunnel):
        require(tunnel.subprotocol is None, "the server selected a subprotocol that no one offered")
        require("Sec-WebSocket-Extensions" not in tunnel.response.headers, "the server agreed an extension that no one offered")

    async def window_15(tunnel):
        expected = AGREED + "; server_max_window_bits=15"
        require(tunnel.response.headers.get("Sec-WebSocket-Extensions") == expected, "the server did not name its window of 15 bits")

    async def agreed(tunnel):
        require(tunnel.response.headers.get("Sec-WebSocket-Extensions") == AGREED, "the second offer was not agreed")

    await closed_normally(target, "/echo", selected, subprotocols=["other", SUBPROTOCOL])
    await closed_normally(target, "/echo", plain, compression=None, subprotocols=["other"])
    # RFC 7692 §7.1.2.1: colibri's encoder holds a window of 32,768 bytes alone, so the server
    # declines an offer that asks a smaller one, and takes the next offer.
    small = ClientPerMessageDeflateFactory(server_max_window_bits=10)
    await closed_normally(target, "/echo", plain, compression=None, extensions=[small])
    await closed_normally(target, "/echo", agreed, compression=None, extensions=[small, ClientPerMessageDeflateFactory()])
    whole = ClientPerMessageDeflateFactory(server_max_window_bits=15, client_max_window_bits=10)
    await closed_normally(target, "/echo", window_15, compression=None, extensions=[whole])


async def echoed(tunnel, message, **options):
    await tunnel.send(message, **options)
    back = await tunnel.recv()
    require(back == message, f"an echo of {len(message)} differs")


async def case_echo(target, compression):
    async def each_length(tunnel):
        for length in LENGTHS:
            await echoed(tunnel, text_of(length))
            await echoed(tunnel, bytes_of(length))
        # Characters of two, three and four bytes (RFC 3629 §3).
        await echoed(tunnel, "caf\u00e9 \u2603 \U0001f426 " * 40)
        # Bytes that do not compress.
        await echoed(tunnel, os.urandom(MESSAGE_LEN_MAX))

    await closed_normally(target, "/echo", each_length, compression=compression)


async def case_fragments(target, compression):
    async def fragmented(tunnel):
        # RFC 6455 §5.4, §5.6: a character may be cut by two frames of one text message.
        await tunnel.send([b"snow \xe2\x98", b"\x83 and bird \xf0\x9f", b"", b"\x90\xa6"], text=True)
        require(await tunnel.recv() == "snow \u2603 and bird \U0001f426", "a fragmented text differs")
        parts = [bytes_of(5000), b"", bytes_of(1), bytes_of(70_000 - 5001)]
        await tunnel.send(parts)
        require(await tunnel.recv() == b"".join(parts), "a fragmented binary message differs")

    await closed_normally(target, "/echo", fragmented, compression=compression)


async def case_pings(target):
    async def pinged(tunnel):
        # RFC 6455 §5.5.2, §5.5.3: a Pong returns its Ping's payload, of 0 to 125 bytes.
        for payload in (b"", b"colibri", bytes_of(125)):
            await asyncio.wait_for(await tunnel.ping(payload), CASE_SECONDS)
        await echoed(tunnel, "after the pings")

    async def ponged(tunnel):
        # The route sends Pings, which the library answers, and then this message.
        require(await tunnel.recv() == PONG_MESSAGE, "the server read no Pong")

    await closed_normally(target, "/echo", pinged)
    await closed_normally(target, "/ping", ponged)


async def case_closes(target):
    # RFC 6455 §7.4.2: a private status code, which the server's Close frame returns.
    async with target.open("/echo") as tunnel:
        await echoed(tunnel, "before the close")
        await tunnel.close(4000, "private")
    require(tunnel.close_code == 4000, f"the server answered 4000 with {tunnel.close_code}")
    tunnel_ended("echo", True, 4000, "none")
    # The server closes first, with 1001, and the library answers.
    async with target.open("/close") as tunnel:
        await tunnel.send("go away")
        try:
            await tunnel.recv()
            require(False, "the server sent a message in place of its Close frame")
        except ConnectionClosed:
            pass
    require(tunnel.close_code == 1001, f"the server closed with {tunnel.close_code}, not 1001")
    require(tunnel.close_reason == GOING_AWAY_REASON, f"the server's reason is {tunnel.close_reason!r}")
    tunnel_ended("close", True, 1001, "none")


async def failed(target, message, code, failure, compression="deflate", **options):
    """Sends a message that breaks a rule, and requires the server's Close frame to name it."""
    async with target.open("/echo", compression=compression) as tunnel:
        try:
            await tunnel.send(message, **options)
            await tunnel.recv()
            require(False, "the server answered a message that breaks a rule")
        except ConnectionClosed:
            pass
    require(tunnel.close_code == code, f"{failure}: the server closed with {tunnel.close_code}, not {code}")
    tunnel_ended("echo", False, 0, failure)


def raw_failed(target, frame, code, failure):
    """Sends bytes that the library never writes, and reads the server's Close frame."""
    with target.socket() as peer:
        lines = "".join(f"{name}: {value}\r\n" for name, value in upgrade_headers().items())
        peer.sendall(f"GET /echo HTTP/1.1\r\nHost: localhost\r\n{lines}\r\n".encode())
        received = b""
        while True:
            piece = peer.recv(4096)
            if not piece:
                break
            received += piece
            if b"\r\n\r\n" in received and frame is not None:
                peer.sendall(frame)
                frame = None
    head, _, frames = received.partition(b"\r\n\r\n")
    require(head.startswith(b"HTTP/1.1 101 "), f"{failure}: the handshake got {head[:12]!r}")
    # RFC 6455 §5.5.1: a Close frame whose body is its status code. A server masks no frame.
    expected = bytes([CLOSE_FRAME, 2]) + code.to_bytes(2, "big")
    require(frames == expected, f"{failure}: the server sent {frames!r}, not a Close frame with {code}")
    tunnel_ended("echo", False, 0, failure)


async def case_failures(target):
    # RFC 6455 §8.1: a text message that is not UTF-8, as it is and compressed.
    await failed(target, b"\xff\xfe", INVALID_PAYLOAD, "TextInvalid", compression=None, text=True)
    await failed(target, b"valid until \xc3\x28" * 20, INVALID_PAYLOAD, "TextInvalid", text=True)
    # RFC 6455 §8.1: a text message whose last character is cut.
    await failed(target, b"caf\xc3", INVALID_PAYLOAD, "TextInvalid", compression=None, text=True)
    # RFC 6455 §10.4: a message of more bytes than the server reads, as it is and compressed.
    await failed(target, bytes_of(MESSAGE_LEN_MAX + 1), MESSAGE_TOO_BIG, "MessageTooBig", compression=None)
    await failed(target, bytes(4 * MESSAGE_LEN_MAX), MESSAGE_TOO_BIG, "MessageTooBig")
    # RFC 6455 §5.1: a client's frame with no mask.
    raw_failed(target, bytes([TEXT_FRAME, 2]) + b"hi", PROTOCOL_ERROR, "FrameUnmasked")
    # RFC 6455 §7.4.1: 1005 is a status code that no endpoint sends.
    close = bytes([CLOSE_FRAME, MASK_BIT | 2, 0, 0, 0, 0]) + (1005).to_bytes(2, "big")
    raw_failed(target, close, PROTOCOL_ERROR, "CloseCodeInvalid")


async def case_pipelined(target):
    async def burst(tunnel):
        # The client writes each message before it reads an echo, so one read of the server
        # holds many frames.
        messages = [text_of(index % 97) if index % 2 else bytes_of(index % 89) for index in range(200)]
        for message in messages:
            await tunnel.send(message)
        for message in messages:
            require(await tunnel.recv() == message, "a pipelined echo differs")

    await closed_normally(target, "/echo", burst)


async def case_together(target):
    async def many(tunnel):
        for index in range(50):
            await echoed(tunnel, text_of(1000 + index))

    # Four tunnels at once, each with compressed messages, on the workers' decoders.
    await asyncio.gather(*(closed_normally(target, "/echo", many) for _ in range(4)))


async def run(target):
    cases = [
        ("refused handshakes", case_refusals, ()),
        ("subprotocol and offers of permessage-deflate", case_handshake, ()),
        ("echoes, compressed", case_echo, ("deflate",)),
        ("echoes, not compressed", case_echo, (None,)),
        ("fragmented messages, compressed", case_fragments, ("deflate",)),
        ("fragmented messages, not compressed", case_fragments, (None,)),
        ("pings in both directions", case_pings, ()),
        ("closes from each side", case_closes, ()),
        ("failures and their status codes", case_failures, ()),
        ("pipelined messages", case_pipelined, ()),
        ("four tunnels at once", case_together, ()),
    ]
    for label, case, arguments in cases:
        await asyncio.wait_for(case(target, *arguments), CASE_SECONDS)
        print(f"case: {label}", flush=True)
    for line in server_lines:
        print(f"server: {line}")


def main():
    if len(sys.argv) not in (3, 4) or sys.argv[1] not in ("ws", "wss"):
        print(__doc__, file=sys.stderr)
        return 2
    bundle = sys.argv[3] if len(sys.argv) == 4 else None
    asyncio.run(run(Target(sys.argv[1], int(sys.argv[2]), bundle)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
