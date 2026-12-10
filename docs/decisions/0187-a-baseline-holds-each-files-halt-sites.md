# Decision 187: a baseline holds each file's halt sites, and a hostile check drives each connection

[All decisions](../decisions.md) · Section: [Correctness](../decisions.md#correctness)

A review of 2026-12-09 found six ways for a peer, or for a program's order of calls, to halt a
process that runs colibri. Each is fixed, with its test. The owner asked on 2026-12-10 for two
checks that keep the class out: a lint rule on halt sites, and a simulator check whose program and
whose peer are hostile. The points below are how this step does it. The owner has not ruled on
them, and reviews them on the step's branch.

## What the six halts shared

Assertions stay on in production (non-negotiable 4), so each one that a peer can make false stops
the process. Invariant 24 states that no assertion is reachable from peer input. Its check was the
fuzzing of each parser, and a convention.

- Three halts were an `assert`. Three were a `catch unreachable`, a `.?` and an access of a
  union's field, which halt as an assertion does and which no reader counts as one.
- Five needed an order of calls that no check ran. The program wrote nothing that colibri owed,
  or it called colibri between two frames of the peer, or it called colibri after a failure.
- The sixth needed a value that is well-formed on the wire and false.

## The rulings

1. **A halt site is an `unreachable` or a `.?` outside a `test` block.** The lint rule
   `halt-site` counts them in each library file. It reads no file of the simulator, of
   `src/testing/` or of the corpus, and no test file.
2. **`tools/lint/halt_site_baseline.zig` records each file's count.** A file whose count differs
   is a finding. So a commit that adds a site changes the baseline, and says why the site cannot
   fail. A site that a peer's bytes or a program's calls reach is an error path instead. A count
   that falls is a finding too, so the baseline stays exact.
3. **The rule counts no `assert`.** Each function holds about two, so a baseline of them changes
   in each commit, and a count that always changes tells a reviewer nothing. The hostile check
   covers them.
4. **The hostile check runs one connection against a driver that is both its peer and its
   program** (design §8 step 105). A seed chooses each step: a call of the program, or a
   well-formed frame with values the seed draws, under a header that colibri's writer wrote. The
   program of some seeds writes nothing that colibri owes. The check requires that each call
   returns, and that a seed's second run does what its first did (invariant 6). A halt stops the
   run, and the command prints each seed before it runs it.
5. **The check keeps calling a connection that failed.** A program learns of a failure from an
   error value, and may call again before it acts on it. Each later call must return.

## What it beat

- **A reason on each site, as a comment the rule requires.** The tree holds 562 sites. A rule
  cannot judge a reason, so a comment that says nothing would pass.
- **A rule that follows a peer's value to an `assert`.** The `peer-index` rule follows names
  inside one function. The three assertions of the review read a parameter or a field, which that
  reading does not see.
- **Edits of valid bytes alone, as the input checks draw them.** An edit seldom gives a frame
  that is valid and whose values are false, and it gives no order of the program's calls.

## What it leaves open

The hostile check starts with h2. The h3, QUIC and h11 connections, and the client's and the
server's own state above them, each need a driver of their own. A model in TLA+ whose walks a
replay drives against the code would reach the orders that a seed finds only by chance.
