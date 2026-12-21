# Decision 187: a hostile check drives each connection as its peer and its program

[All decisions](../decisions.md) · Section: [Correctness](../decisions.md#correctness)

A review of 2026-12-09 found six ways for a peer, or for a program's order of calls, to halt a
process that runs colibri. Each is fixed, with its test. The owner asked on 2026-12-10 for two
checks that keep the class out: a lint rule on halt sites, and a simulator check whose program and
whose peer are hostile. Both were built. The owner ruled the same day to remove the lint rule, and
to keep the hostile check.

## What the six halts shared

Assertions stay on in production (non-negotiable 4), so each one that a peer can make false stops
the process. Invariant 24 states that no assertion is reachable from peer input. Its check was the
fuzzing of each parser, and a convention.

- Three halts were an `assert`. Three were a `catch unreachable`, a `.?` and an access of a
  union's field, which halt as an assertion does and which no reader counts as one.
- Five needed an order of calls that no check ran. The program wrote nothing that colibri had to
  send, or it called colibri between two frames of the peer, or it called colibri after a
  failure.
- The sixth needed a value that is well-formed on the wire and false.

## The rulings

1. **The hostile check runs one connection against a driver that is both its peer and its
   program** (design §8 step 105). A seed chooses each step: a call of the program, or a
   well-formed frame with values the seed draws, under a header that colibri's writer wrote. The
   program of some seeds writes nothing that colibri has to send. The check requires that each call
   returns, and that a seed's second run does what its first did (invariant 6). A halt stops the
   run, and the command prints each seed before it runs it.
2. **The check keeps calling a connection that failed.** A program learns of a failure from an
   error value, and may call again before it acts on it. Each later call must return.

## What it beat

- **A lint rule that counts halt sites.** The rule `halt-site` held each library file to a
  recorded count of its `unreachable` and `.?` outside tests: 562 sites in 198 files. It was
  built and removed on 2026-12-10, for these reasons:
  - It would have flagged two of the six halts. It counted no `assert`, no access of a union's
    field, no `@intCast` and no overflow, which halt the same way.
  - It could not tell a site that a peer reaches from one that nothing reaches. It told a
    reviewer only that a count changed.
  - A function that moved between two files changed two counts.
  - An author could pass it with an `assert` in place of a `.?`.
  - It found no halt. The hostile check found one on its first run.
- **A rule that follows a peer's value to an `assert`.** The `peer-index` rule follows names
  inside one function. The three assertions of the review read a parameter or a field, which that
  reading does not see.
- **Edits of valid bytes alone, as the input checks draw them.** An edit seldom gives a frame
  that is valid and whose values are false, and it gives no order of the program's calls.

## What it leaves open

The 562 sites are read once, by a person, and a site that a peer reaches becomes an error path.
The hostile check started with h2 (design §8 step 105), and QUIC and h3 followed (steps 106 and
107), then `server.Engine` (step 108), the h11 connection (step 109) and
`client.ConnectionPool` (step 110), that pool over TLS and QUIC (step 111), and the engine over
TLS and QUIC (step 113). A model in TLA+
whose walks a replay drives against the code reaches the orders that a seed finds only by
chance. `spec/tla/h11_server_calls` is the first, for the h11 server connection (step 112).
A test fails while a driver does not call a public function of its type, and the nightly job
runs each check from new seeds (step 114).
