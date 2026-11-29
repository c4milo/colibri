# Design §8 step 82: form bodies, read as a stream and written in place, 2026-11-29

[Design §8, the build plan](../../design.md#8-build-plan)

([decision 177](../../decisions/0177-http-reads-and-writes-form-bodies.md),
[#170](https://github.com/c4milo/colibri/issues/170)). `http` gains a reader and a writer of
`multipart/form-data` (RFC 7578), and a writer of urlencoded pairs. No name of `server` or of
`client` changes, and the module graph gains no edge: both import `http` already.
- **The public names**, each with the program that needs it (decision 115). The root of `http`
  gains `MultipartReader`, `MultipartWriter` and `multipart`.
  - `http.MultipartReader`, for a server's route that takes a form:
    - `init(boundary)` copies the boundary, and refuses one outside RFC 2046 §5.1.1.
    - `next(input)` reads the front of `input`, and returns a `Step`: the count of bytes it
      read, and one `Event`.
    - `finish()` refuses a body that ended before its close delimiter.
    - Its types are `Part`, `Event`, `Step`, `InitError` and `ReadError`.
  - `http.MultipartWriter`, for a client that posts a form:
    - `init(boundary)` copies the boundary, under the same rule.
    - `part(buffer, part)` writes the delimiter and one part's head, and returns those bytes.
    - `finish(buffer)` writes the close delimiter.
    - `content_type(buffer)` writes the value of the request's Content-Type, with the boundary.
    - `body_len(boundary_len, parts)` gives the whole body's length.
    - Its types are `Part`, `InitError` and `WriteError`.
  - `http.multipart.boundary(content_type)`, for the route: the `boundary` parameter of a
    Content-Type whose media type is `multipart/form-data`, or null.
  - `http.multipart.boundary_from(random)`, for the client: 16 random bytes of the program's as
    32 boundary characters.
  - `http.multipart.unescape(value, buffer)`, for a route that shows a name to a person: the
    three escapes of the HTML Standard's algorithm, read back.
  - `http.QueryParameters.write(buffer, pairs)` and `http.QueryParameters.Pair`, for a client
    that posts a form with no file.
  - `http.constants.limits.multipart_part_head_len_max` and `multipart_parts_max`, and
    `http.constants.protocol.multipart_boundary_len_max`, RFC 2046 §5.1.1's 70.
- **The reader's events.** One `next` returns one of five:
  - `more`: the bytes left begin a delimiter or a part's head that is not whole. The program
    passes them again, with the bytes that follow.
  - `part`: a part's head. `name`, `filename` and `content_type` are slices of `input`, as they
    were sent.
  - `bytes`: bytes of the part's content, a slice of `input`.
  - `part_end`: the part's content ended at a delimiter.
  - `end`: the close delimiter arrived. Each later call reads its whole input and returns `end`
    again, since RFC 2046 §5.1.1 says to ignore the epilogue.
- **What the reader holds back.** A byte of content is handed on once it cannot begin a
  delimiter. The delimiter is a CRLF, two hyphens and the boundary, 74 bytes at most, so the
  reader leaves at most 73 bytes of a piece unread for that reason. A part's head is left unread
  until its last CRLF arrived, up to `multipart_part_head_len_max`.
- **Two changes from the proposal in the issue.**
  - `next` takes no `ended`. A stream route cannot tell that a piece is the last one:
    `server.RequestBodyStream.ended` is true only after `next` returned null. So the route calls
    `finish` then, and the reader refuses a body that was cut.
  - The writer writes a part's Content-Type when the program names one. A part with a file name
    and no content type gets `application/octet-stream` (RFC 7578 §4.4). A part with neither
    gets no Content-Type, as the HTML Standard's algorithm sends a field that is no file. The
    comment of 2026-11-29 on the issue said a part with no file name never gets one, which
    would refuse a part of JSON beside a file.
- **A quoted value is handed on as it was sent.** The reader ends a quoted value at the first
  `"` that no backslash precedes, and leaves a backslash pair in the slice, since it copies no
  byte. `unescape` reads the three escapes of the HTML Standard alone.
- **Not built in this step:** a `.form` struct on a route; a nested `multipart/mixed` part; a
  charset. Decision 177 says why.
- **The checks**, which this entry records once each ran:
  - The examples of RFC 2046 §5.1.1 and of RFC 7578 as vectors (decision 25).
  - A property: each split of a body into pieces gives the events of the whole body, and no
    input halts the reader. It runs over a corpus and under the fuzzer.
  - A round trip: the reader reads what the writer wrote.
  - Both directions against curl and Go's `mime/multipart`, in `tools/forms_interop.sh`.
  - An upload of 32 MiB as a file part in `tools/large_transfers.sh`.
  - An example of each direction, and a section of docs/usage.md.
  - Mutations of each refusal.
