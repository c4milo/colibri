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
    - `body_len(parts)` gives the whole body's length, before a part is written.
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
    `http.constants.protocol.multipart_boundary_len_max`, RFC 2046 §5.1.1's 70, with
    `multipart_delimiter_prefix` and `multipart_delimiter_len_max` beside it.
- **The reader's events.** One `next` returns one of five:
  - `more`: the bytes left begin a delimiter or a part's head that is not whole, or none is
    left. The program passes the bytes left again, with the bytes that follow.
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
- **A quoted value of a part's Content-Disposition ends at its first `"`.** The HTML Standard's
  algorithm writes each `"` of a name as `%22`, and "must not perform any other escapes". So a
  backslash is a byte of the name, as in a browser's `filename="a\"` for a file named `a\`.
  - The entry first said that a backslash escapes the `"` after it, as RFC 2183's quoted-string
    allows. Under that rule the reader refused what the writer wrote for a name that ends with
    a backslash, and misread a browser's.
  - A sender that writes a quote as `\"` is refused with `HeadMalformed`, since bytes follow
    the quote that ended the value. It is never read as another name.
  - `multipart.boundary` reads the request's Content-Type, a field of the message, so a
    backslash there begins a quoted-pair (RFC 9110 §5.6.4). A boundary holds no backslash, and
    the call returns null for a value that holds one.
- **What the reader takes beside RFC 2046 §5.1.1's grammar.**
  - A body of no part: the close delimiter alone.
  - Any bytes after the close delimiter. The grammar has whitespace and a CRLF before the
    epilogue, and says to ignore the epilogue.
  - A part with no content whose delimiter follows the head's last line, as the grammar's
    `body-part := MIME-part-headers [CRLF *OCTET]` allows.
- **A refusal changes nothing in the reader.** The same bytes are refused again, with the same
  error.
- **A head's field name is a token.** RFC 7578 §4.8 says to ignore each field of a head but
  three. The reader ignores one whose name is a token, as RFC 9110 §5.1 requires of a field
  name of the message. It refuses a line with no ":", a name that holds whitespace, and a
  folded line. So no reader takes `Content-Disposition :` for a field that this reader skipped.
  A second Content-Disposition, `name`, `filename` or Content-Type is refused the same way.
- **Not built in this step:** a `.form` struct on a route; a nested `multipart/mixed` part; a
  charset. Decision 177 says why.
- **The checks**, on x86-64 Linux on 2026-11-29. `zig build test` passed 4,428 of 4,430 tests and
  skipped 2, and `zig build test-http` runs the 150 tests of `http`.
  - The examples of RFC 2046 §5.1.1 and of RFC 7578 §4.5 and §4.6 are vectors (decision 25). Each
    vector, and each refusal, runs whole, cut at each single place, and in five patterns of
    pieces, and must give the same events.
    - RFC 2046's example has a part with no head, and RFC 7578 §4.5's is coded in
      quoted-printable. As printed, the reader refuses both. The vectors hold each with the
      Content-Disposition that RFC 7578 §4.2 requires, and without the coding.
  - A property: each split of a body into pieces gives the events of the whole body, the reader
    leaves fewer bytes unread than the longest head, and a refusal leaves the reader as it was.
    It runs over a corpus and over every body of up to two bytes.
  - A round trip: the reader reads what the writer wrote, with each byte value in a name, a file
    name and a content, and over a corpus.
  - A run that is not kept, of seeded random bodies in ReleaseSafe: 800,000 bodies of tokens and
    of parts through the split property, and 299,067 written forms read back. None differed.
  - Zig's fuzzer, `zig build test-http -Dfuzz -Drelease --fuzz=300K`, exited 0. Its report names
    one property of `field.zig` alone, so it does not show that the new properties ran. Without
    `-Drelease` the run stops with "pcs_len was zero": on x86-64 Linux, Zig's own backend builds
    Debug, and writes no coverage map.
  - `examples/server_form.zig` posts a form of each kind from `client.ConnectionPool` to a
    `server.Router` over h2, and checks each byte. `zig build example-server_form` passed. Each
    block of its file ends as a delimiter begins, so the route must keep bytes, and the example
    fails when it kept none.
  - docs/usage.md has the section "Forms", and `tools/doc_snippets.sh` passed.
  - Mutations: 96, each CAUGHT. In the first run 7 were NOT CAUGHT:
    - A second Content-Disposition that names nothing had no test: the check of a second `name`
      refused the vector that held two. Two vectors now hold a second one with no `name`.
    - Six mutations of `uri_query_write.zig`: its tests did not run, since the root's `files`
      did not name the file, and nothing in a test read `QueryParameters.write`. The root names
      it now, and `multipart_reader_head.zig` beside it.
  - `tools/forms_interop.sh` passed. The test-only server's `--routes forms` mode
    (`src/testing/server/server_forms.zig`) reads and writes the forms.
    - curl 8.5.0 posts two fields and a file over h11 and h2. The server reports each part's
      name, bytes and SHA-256, and the file's name with curl's `%22` for each quote.
    - Go 1.24.7's `mime/multipart` posts the same form, and its `net/url` posts pairs.
    - Go's `mime/multipart` reads the form that the server writes, and `net/url` its pairs.
    - Four bodies get 400: a quote written as `\"`, a cut body, a part in base64, and a body
      that is no form. Go's writer writes a quote of a file's name as `\"`, so a Go client that
      posts such a name gets 400.
- **Open, for the owner's ruling: a kept byte and the router's body memory.** An upload of
  32 MiB as a file of a form got 413 from the route of `--routes forms`, whose entries hold
  8,192 bytes of body memory.
  - The router joins the bytes that a route kept with the next event's bytes in the entry's
    `request_body_bytes`, and answers 413 past it (decision 163 ruling 6).
  - The reader leaves a byte unread when a piece ends with a carriage return, since a delimiter
    may begin there. In the upload it did so 19 times, at pieces of about 16 KiB. The next
    event of about 16 KiB then did not fit beside the kept byte.
  - With 262,144 bytes of body memory the same upload is read whole over h11 and h2, and its
    SHA-256 is the file's. So the reader is right, and the route's memory must hold the longest
    body event.
  - A reader that reads the first bytes of a delimiter, and hands them on from its own copy of
    the delimiter when no boundary follows, would leave only a cut head unread. A reader that
    also holds a head of `multipart_part_head_len_max` bytes would leave nothing unread.
    Decision 177 refused a reader that copies a head, so neither is built.
  - The upload of 32 MiB in `tools/large_transfers.sh` waits for that ruling.
