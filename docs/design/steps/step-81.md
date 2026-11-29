# Design §8 step 81: a check of large transfers on 16 connections, 2026-11-29

[Design §8, the build plan](../../design.md#8-build-plan)

([#169](https://github.com/c4milo/colibri/issues/169)). The judge's first run of
[step 80](step-80.md) found the test-only server losing responses of 256 KiB over TLS on 16
connections, and no check did. The owner asked on 2026-11-29 for a check of large transfers on
many connections in `tools/ci.sh`.
- **What no check covered.**
  - The largest response that a check fetched from the TCP server was 256 KiB, and only the
    judge fetched it on more than one connection.
  - The largest request content that the server took in a check was 300,000 bytes, from curl,
    nghttp and Go's client, and each check read only the status.
  - Every byte of `--body` was `x`, so a response whose bytes had moved read the same.
- **No name of the library changes.** The change is in `src/testing/` and `tools/`.
- **The content pattern.** Byte `i` of a content is `i % 251`, as the test-only client's
  request content is (`constants.request_content_period`). A byte that is lost, added, changed
  or moved is then a byte out of its place. `server_content_pattern.zig` holds `fill`, which
  writes the pattern, and `matches`, which checks bytes at an offset, a piece of 4,096 bytes at
  a time against a table.
- **The server takes `--pattern`.**
  - The bytes of `--body` are the pattern. `server_mode.set_answer_body` writes them once at
    the start into storage of its own, and without `--pattern` each byte is `x`, as before.
  - `--body` takes up to 8 MiB, where it took 1 MiB. The 1 MiB array of `x` left the program.
  - `Answers` checks each piece of a request's content at the offset that request has read
    to. A piece that differs marks the request, and no later piece clears the mark. The
    request then gets 422 with no content (RFC 9110 §15.5.21). Each request of a connection
    has its own offset and its own mark, as two h2 streams need.
  - The flag goes with no mode that answers by itself: `--echo`, `--routes` and `--coded`.
  - Without `--pattern` the server reads no content and writes what it wrote. The judge's
    inputs name no `--pattern`, so their servers answer as before.
  - A request's record now holds one `Answer` in place of its two flags: the content, no
    content for HEAD, 501 for CONNECT, or 422. It also holds the phase of its offset in the
    pattern's period, one byte. So the record is no larger, and a request with no content
    costs what it cost. A first form, with the whole offset and one more flag, counted 14
    instructions more a request. Under callgrind, as in step 80, this form counts 10,913 for
    h2 against 10,912, and 15,585 for h11 against 15,583.
- **The check**, `tools/large_transfers.sh`, over h11 and over h2, each in cleartext and over
  TLS under the test identity of `src/testing/testdata/`:
  - h2load fetches a response of 4 MiB on 16 connections, 64 times over h11 and 160 times
    over h2, 10 streams a connection. Every request must end with 200, and the content that
    h2load counts must be every byte: 268,435,456 and 671,088,640.
  - curl fetches the response 16 times at once on 16 connections, and over h2 also as 16
    streams of one connection. `cmp` must find each response equal to the pattern.
  - h2load posts 32 MiB of the pattern 16 times at once on 16 connections, and every request
    must end with 200.
  - curl posts the same 32 MiB with the last byte changed, and the request must end with 422.
    So the server read the content to its end, and its check refuses one wrong byte.
  - Each load ends within 120 seconds or the check fails. Each takes under a second.
  - Four servers run, two for the responses and two for the request content, each on port 0.
- **In `tools/ci.sh`** the section is "Large transfers on 16 connections, cleartext and TLS",
  and the report holds the check's lines beside the interop checks'. CI's job installs h2load
  already, for the throughput section.
- **What the check does not cover.**
  - h3. `tools/quic_udp.sh` fetches files of 3 MB from the UDP server, byte for byte.
  - A transfer past 4 GiB, whose counts pass 32 bits.
  - `colibri.Server`'s own loop. The check runs the test-only server's loop, which the judge
    measures.
  - A coded response. `--pattern` goes with no coding.
  - multipart/form-data and byte ranges. colibri parses neither: a content is bytes that the
    program reads.
- **The checks.**
  - `server_content_pattern.zig`: the pattern's byte is its index modulo the period; bytes
    match only at the offset they hold, whatever piece or period their end falls in; and one
    changed byte fails the match in the first piece, a later one and the last.
  - `server_session_answer_test.zig`, over a stand-in engine that notes each response's
    status: a content that is the pattern gets 200 in whatever pieces it arrives; one changed
    byte gets 422 with no content, and later bytes do not clear it; a content that lost its
    first byte, or holds a piece twice, gets 422; each request's content is checked at its
    own offset and keeps its own mark; without `--pattern` no content is read; and HEAD's
    response ends at its head, CONNECT's is 501, and the engine is asked for no content of
    either.
  - `server_options.zig` and `server_mode.zig`: `--pattern` takes no value and goes with no
    mode that answers by itself, `--body` takes 8 MiB and not a byte more, and its bytes are
    the pattern with `--pattern` and `x` without.
  - Mutations against `zig build test-testing`, each CAUGHT, 20: a piece checked at no
    offset, or at the content's first offset; only the first piece checked; a piece that
    differs still matches; the pattern written one byte late; a request's offset that stays
    at 0, or whose phase passes the period; a wrong byte that marks no request; a later piece
    that clears the mark; content checked without `--pattern`, and never checked; a refused
    request that still gets content, or gets 200; a request marked by another's number; HEAD
    that gets the content, and CONNECT that gets 200; `--pattern` read as off, and taken with
    a mode that answers by itself; `--body`'s bytes the pattern without `--pattern`; and
    `--body` one byte past its most. HEAD that gets the content was NOT CAUGHT until the
    test of each method's response was written: the engine drops the content of a response
    to HEAD itself, so the bytes a socket sent were the same.
  - Six servers, each built with one fault, against `tools/large_transfers.sh`. The check
    failed on each:

    | The fault | Where the check failed |
    | --- | --- |
    | A whole send in cleartext keeps its bytes in the output | h11 in cleartext: a download did not end with 200 |
    | A whole send over TLS keeps its records | h11 over TLS: a download did not end with 200 |
    | h2 opens the connection's window for no request content | h2 in cleartext: an upload did not end with 200 |
    | The server checks no request content | an upload whose last byte is changed ended with 200, not 422 |
    | The server's `main` leaves the content check off | an upload whose last byte is changed ended with 200, not 422 |
    | The server's `main` writes `--body`'s bytes with no pattern | h11 in cleartext: download 1 is not the pattern |
- **Run on 2026-11-29, on x86-64 Linux in a container with no IPv6 and no Docker:**
  `tools/large_transfers.sh`, which ended with "every transfer arrived whole, over h11 and h2,
  in cleartext and over TLS" in 5 seconds after the build, on io_uring; `zig build test`,
  4,374 of 4,376 tests with 2 skipped; `zig build lint`; `zig fmt --check`;
  `tools/doc_snippets.sh`; `tools/deadlines.sh`; and `tools/h11_server_interop.sh --tls go` and
  `tools/h2_server_interop.sh --tls go`, whose POST of 300,000 bytes that are not the pattern
  still ends with 200.
- **Not run:** `tools/ci.sh` as a whole, whose other sections need Docker. Its new section runs
  the script above, and `bash -n` reads the file.
