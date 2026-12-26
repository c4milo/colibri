"""The delay relay of tools/h2_windows.sh (decision 179 as amended, design §8 step 84).

A TCP relay on loopback that holds each byte for a fixed time in each direction, so a connection
through it has a round trip of twice that time. It holds at most PIPE_LEN bytes in flight in each
direction, far more than any window of colibri's, so the windows and not the relay limit a
transfer. It prints `listening on port <port>` once its socket is bound
(https://github.com/c4milo/colibri/issues/94).

    delay_relay.py <upstream-port> <one-way-milliseconds>
"""

import asyncio
import collections
import sys
import time

# The bytes one read takes, and the bytes the relay holds in flight in each direction at most.
CHUNK_LEN = 1 << 16
PIPE_LEN = 256 << 20
MILLISECONDS_PER_SECOND = 1000


async def pump(reader, writer, delay):
    """Moves the bytes of one direction, each one `delay` seconds after it arrived."""
    queue = collections.deque()
    held = 0
    writable = asyncio.Event()
    writable.set()
    arrived = asyncio.Event()
    ended = False

    async def take():
        nonlocal held, ended
        while True:
            await writable.wait()
            data = await reader.read(CHUNK_LEN)
            if not data:
                ended = True
                arrived.set()
                return
            queue.append((time.monotonic() + delay, data))
            held += len(data)
            if held >= PIPE_LEN:
                writable.clear()
            arrived.set()

    async def give():
        nonlocal held
        while True:
            while not queue:
                if ended:
                    writer.close()
                    return
                arrived.clear()
                await arrived.wait()
            due, data = queue[0]
            wait = due - time.monotonic()
            if wait > 0:
                await asyncio.sleep(wait)
            queue.popleft()
            writer.write(data)
            await writer.drain()
            held -= len(data)
            if held < PIPE_LEN:
                writable.set()

    await asyncio.gather(take(), give(), return_exceptions=True)


async def main():
    upstream_port = int(sys.argv[1])
    delay = int(sys.argv[2]) / MILLISECONDS_PER_SECOND

    async def accept(client_reader, client_writer):
        upstream_reader, upstream_writer = await asyncio.open_connection("127.0.0.1", upstream_port)
        await asyncio.gather(
            pump(client_reader, upstream_writer, delay),
            pump(upstream_reader, client_writer, delay),
            return_exceptions=True,
        )

    relay = await asyncio.start_server(accept, "127.0.0.1", 0)
    print(f"listening on port {relay.sockets[0].getsockname()[1]}", flush=True)
    async with relay:
        await relay.serve_forever()


asyncio.run(main())
