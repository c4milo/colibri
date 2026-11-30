# Design §8 step 85: a form fills a struct by field name, 2026-11-30

[Design §8, the build plan](../../design.md#8-build-plan)

([decision 180](../../decisions/0180-a-form-fills-a-struct-by.md)). A route reads a form's fields
by name, from a body of urlencoded pairs or of `multipart/form-data`, and a stream route also gets
each file part's bytes as they arrive. The module graph gains no edge: `server` imports `http`
already.

- **The public names**, each with the program that needs it (decision 115).
  - The root of `http` gains `FormReader`, for a program that reads a form with no router.
    `http.FormReader(Fields)` has three calls and five types:
    - `init(content_type, storage)` reads the request's Content-Type, and starts the reader of
      its media type. Each value it reads goes into `storage`.
    - `next(input)` reads the front of `input`, and returns a `Step`: the count of bytes it read,
      and one `Event`.
    - `finish()` returns the `Fields` once the body ended.
    - Its types are `Event`, `Step`, `InitError`, `ReadError` and `FinishError`.
  - The root of `server` gains `FormFile`, the piece of a file part that a stream route's
    `on_file` gets: `name`, `filename`, `content_type`, `bytes` and `end`.
  - `server.RequestContext` gains `form(Fields)`, for a route that names `.form`: the fields,
    during a function route's call and a stream route's `on_form` alone.
  - A route entry takes `.form = Fields`. A stream route with `.form` may declare `on_file` and
    `on_form`, and may not declare `on_data`.
- **What the compiler refuses**, each with a message of its own:
  - a `Fields` whose field is no `[]const u8` or `?[]const u8` and has no default, unless
    `Fields` is `http.QueryParameters`;
  - a function route with `.form` in a table whose `request_header_bytes` is 0, since its call
    comes at the body's end;
  - a stream route with `.form` that declares `on_data`;
  - a route with no `.form` that declares `on_file` or `on_form`;
  - an `on_file` that takes other than the context, `*server.RequestContext`, `*State`,
    `*const server.FormFile` and `*server.Response`, and an `on_form` that takes other than the
    context, `*server.RequestContext`, `*State` and `*server.Response`;
  - a route with `.form` whose chain holds a middleware's `wrap_body`, since the reader takes the
    body's bytes as they arrived.
- **The checks**, on x86-64 Linux on 2026-11-30.
  - `zig build test` passed 4,487 of 4,489 tests and skipped 2.
  - `zig build test-http` runs the reader's 15 tests. Each body of pairs and of parts runs whole
    and cut at each length of piece, and must give the same fields and the same file events. A
    property holds the reader with `http.QueryParameters` to `QueryParameters.read` over bodies
    the fuzzer writes, cut at each place.
  - `zig build test-server` runs the router's 9 tests of `.form`, in
    `src/server/router/router_form_test.zig`. The tests of a body with a file part cut it at each
    length of piece.
  - `zig build router-check` compiles each refusal of decision 180 in
    `tools/fixtures/router_refused.zig`, and each must fail with its message. The case `accepted`
    holds a route with `.form`, which must compile.
  - `zig build example-server_form_fields` and `zig build example-form_reader` passed, and
    `tools/doc_snippets.sh` passed.
  - `tools/forms_interop.sh` passed, with curl 8.5.0 and Go 1.24.7. curl posts pairs and parts to
    `POST /fields` over h11 and h2, and the route reports the fields it filled by name. It answers
    400 to a file part and to a form with no title, and 415 to a body that is no form. curl and
    Go's `mime/multipart` post two fields and a file to `POST /fields-upload`, whose `on_file`
    reports the file's SHA-256.
- **Mutations**, 53, each measured against the narrowest step that compiles its file. 45 were
  CAUGHT in the first run, and 8 were NOT CAUGHT. A test now covers each of the 8, and each is
  CAUGHT.
  - Against `zig build test-http`, 30: the pairs' splits, their decoding, the first value that
    wins, the media types, the file parts, the end of a field, the cut body, the defaults and
    `Full`. NOT CAUGHT: a second "=" in a value, a value that no field keeps, a multipart media
    type in capitals, whitespace before its ";", and `Full` for multipart parts.
  - Against `zig build test-server`, 16: each status, the file's head, pieces and end, a route
    that ended its response in `on_file`, the form that the context lends, and the window. NOT
    CAUGHT: `Full` answered with 400, since the test's pairs ran out of storage first; a function
    route that takes a file part, since the test's form also lacked a field; and a refusal at the
    head that the router then ignores. The router still refused that request, but it opened the
    stream's window, which a test now reads.
  - Against `zig build router-check`, 7, each refusal of decision 180, each CAUGHT.
