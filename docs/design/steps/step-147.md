# Design §8 step 147: a client's certificate over TCP, and the pin that admits it, 2026-12-24

[Design §8, the build plan](../../design.md#8-build-plan)

Two hosts of one operator that connect over TCP must each know which host is at the other end. The
server's half existed. This step adds the client's half and adopts
[decision 202](../../decisions/0202-a-server-knows-its-clients-by-pins.md), whose choices the owner has
not ruled.

## The change

The names that a program reaches:

| Name | What it does |
| --- | --- |
| `tls.record.present` | gives a client's configuration an identity |
| `tls.record.require_client` | makes a server's configuration ask for a certificate, and names the pins that it admits |
| `tls.record.Server.client_pin_index` | gives the index of the client's pin after the handshake |
| `tls.record.IdentityError` | names what `present` refuses |

- `identity_into` of `src/tls/config.zig` now fills a client's slots as it fills a server's.
- Each client reads its input through chapulin's `record_in_flight`, which writes the records of a
  presented certificate into the caller's output, and nothing for a client with no identity.
- `examples/client_certificate` runs both sides in memory. The program that needs the calls has hosts
  that connect to each other and must know each other.

No limit changes, and no session of a client or a server grows.

## Tests

`src/tls/record/record_client_certificate_test.zig` holds nine tests:

- the server names the right pin of two, for a P-256 key and for an RSA key, and data then moves both ways;
- the pin is null before the handshake completes, and on a server that asks for nothing;
- a client with another key, or with none, is refused, and reads the alert;
- a client that refuses its server sends the alert, though it holds an identity;
- a chain of the longest length runs at each length of output, in steps of 64 bytes. Below its need, the
  handshake fails with `error.OutputTooSmall`, and the server opens each record that went out;
- `present` and `require_client` return an error for each value that no session could use.

The last but one found a defect of the first version. After an output that was too small, it sent an
alert that no peer could open, as choice 5 of the decision tells.

## Mutations

20 mutations, against `zig build test-tls`. 18 were CAUGHT, one of them after a new test: the failed
flight's records left out of `failure_written`. Two were NOT CAUGHT, and no input reaches either one:

- `read_flight` writes the flight at the start of the output, and not after what the call wrote before.
  A server sends its flight only after it read the whole ClientHello, so the call wrote nothing before.
- `failure_alert` halts, and does not return 0, for an output with no room for an alert. chapulin gives no
  failure but `Io` after a record of the flight went out. The check stays, because such a failure would be
  an error of chapulin's and not a reason to halt.

## Checks met

Run in an x86-64 Linux container, on main's 8d7d170c with the change:

- `zig build test --summary all`: 4,984 of 4,986 tests passed and 2 skipped. The lint then named two
  missing citations and the literals of a test. After the correction, `zig build lint`, `zig build fmt` and
  `zig build test-tls` (103 of 103) pass.
- `zig build test-tls test-tls-keylog -Dcpu=x86_64`, on a CPU model without the AES instructions: passes.
- `zig build examples`: passes, `client_certificate` among them.
- `tools/tls_handshake.sh` and `tools/tls_accept.sh`, against Go's TLS: both pass.
- `tools/doc_snippets.sh`: every Zig block is an excerpt of code that runs.

`tools/consumer_check.sh` stopped there at a package that Zig could not fetch through the container's
proxy. The tests did not run on macOS, and no peer of another implementation has presented a certificate
to colibri or asked colibri for one.

A last commit moves each example's pin to the commit that holds the calls (decision 181).
