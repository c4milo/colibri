# Decision 188: cocuyo takes DNSSEC's checks from stdx, and colibri retires `dnssec`

[All decisions](../decisions.md) · Section: [The h2 connection](../decisions.md#the-h2-connection)

Ruled by the owner on 2026-12-10. It amends
[decision 142](0142-dnssecs-signature-checks-are-a-module.md). cocuyo rules its own side, on its
decision 35, before colibri changes.

## Why decision 142 no longer holds

Decision 142 put DNSSEC's checks in colibri for one reason. A program links one copy of chapulin's
TCP object, and colibri was the one package that built it (decision 94). cocuyo could reach
chapulin only through colibri.

[Decision 174](0174-colibri-takes-chapulin-through-stdx-as.md) removed that reason on 2026-11-25.
stdx is now the one package that asks chapulin for its objects, and `stdx.crypto.dnssec` exports
chapulin's DNSSEC calls. colibri's `dnssec` reads them from there. A program that names stdx beside
colibri, at colibri's commit and with `.crypto = true`, reads the same object.

connect-zig's `oidc` already calls `stdx.crypto.jws` this way, with no colibri module between.

## The ruling

1. **cocuyo's verifier imports `stdx.crypto.dnssec`.** `cocuyo_dnssec` names stdx at the commit
   colibri pins, with `.crypto = true`, as cocuyo's DoT, DoQ and DoH examples already do. cocuyo
   amends its decision 35 and its graph rule, which now lets no module in `io/` reach stdx except
   through colibri. That ruling is cocuyo's.
2. **What colibri's module did moves to cocuyo.** colibri's `dnssec` does three things beyond the
   calls themselves:
   - `algorithm` and `digest_type` return null on a target where chapulin builds no DNSSEC.
     colibri reads `@hasDecl(stdx.crypto.tls.c, "ch_dnssec_verify")` for this.
   - They convert a record's byte to an algorithm or a digest type, or to null for a number that
     colibri cannot check.
   - `verify` and `Hash.init` rename chapulin's `error.Auth` and `error.Invalid` to
     `error.SignatureVerificationFailed` and `error.InvalidEncoding`.

   cocuyo writes the first two over chapulin's enums, or asks stdx to export them. It keeps or
   drops the error names.
3. **chapulin's names reach cocuyo.** `stdx.crypto.dnssec` is `chapulin.tcp.dnssec`, unchanged. A
   chapulin rename then breaks cocuyo through a stdx bump, and not colibri. Decision 142 refused
   this. It is accepted now because stdx exports chapulin's other calls the same way (stdx's
   decision 87 as amended), and connect-zig already builds on them.
4. **colibri removes `dnssec` after cocuyo moves.** The removal takes the module, its edge in
   design §3, its export from the root of `colibri`, `examples/dnssec_check/`, and its section in
   docs/usage.md. It goes in the next release that breaks names (decision 115). cocuyo moves
   first, so no cocuyo commit builds against a colibri that lacks the module it imports.

## What it saves, and what it does not

- It saves one library module, one edge of the module graph, about 240 lines of code and tests,
  one example, and a DNS concept in an HTTP library.
- It does not make the TCP object smaller. stdx's build sets chapulin's `DNSSEC` on each host
  target itself (stdx's `build/crypto.zig`), whatever colibri builds. A smaller object needs an
  option in stdx, which is stdx's ruling.

## The alternatives

- **Keep decision 142 as it is.** colibri keeps a module that renames stdx's calls for one
  consumer. Its names stay stable when chapulin renames. The cost is a module and a public API
  that no HTTP program uses.
- **stdx gives DNSSEC names of its own.** stdx then carries the promise decision 142 gave. This
  is stdx's ruling, and this decision does not wait for it.
