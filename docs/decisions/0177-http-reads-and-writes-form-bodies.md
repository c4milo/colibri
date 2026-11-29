# Decision 177: `http` reads and writes form bodies: `multipart/form-data` as a stream, and urlencoded pairs

[All decisions](../decisions.md) · Section: [The h2 connection](../decisions.md#the-h2-connection)

Ruled by the owner on 2026-11-29, for [#170](https://github.com/c4milo/colibri/issues/170) (design
§8 step 82). colibri parsed no form: a program that took the submission of an HTML form, or
posted one, read and wrote the bytes itself.
- **Both body formats.** `multipart/form-data` (RFC 7578) in both directions, and bodies of
  `application/x-www-form-urlencoded`. Beat: multipart alone, which leaves a program to write
  the pairs of a form that holds no file.
- **A reader that holds no part.** `http.MultipartReader` takes the body's bytes as they arrive.
  It reports a part's head, the bytes of the part's content where they are, the part's end and
  the body's end. Its state is the delimiter and two counters. An uploaded file is never held
  whole, since colibri has no heap and opens no file (non-negotiables 1 and 4).
  - A part's head is reported once it arrived whole. So its name, its file name and its content
    type are slices of the caller's bytes, and the reader copies none.
  - The reader says how many bytes it read, and leaves the bytes it cannot judge yet. A stream
    route keeps those with `server.RequestBodyStream.keep`, and gets them again with the bytes
    that follow.
- **A writer that copies no content.** `http.MultipartWriter` writes each part's delimiter and
  head, and the close delimiter, into the program's buffer. The program's own bytes go out in
  place between them. `body_len` gives the whole body's length, so a client sends a
  Content-Length.
- **The boundary is the program's.** colibri reads no random source (non-negotiable 5).
  `http.multipart.boundary_from` writes 16 random bytes of the program's as 32 characters. RFC
  2046 §5.1.1 allows a boundary that is unlikely to occur in the data, with no scan of the data.
- **The reader and the writer first, in `http`.** A route reads its body and calls the reader
  itself. The owner compared the two routes for a form of text fields before he ruled. Beat: a
  `.form` struct on a route in the same step, filled by field name as `.query` is. It adds two
  public names and rules for media types, file parts and memory, and it can follow on the same
  reader.
- **Names and file names follow browsers.** RFC 7578 §2 lets a sender percent-encode them, and
  gives a receiver no rule to rely on. The WHATWG HTML Standard's `multipart/form-data` encoding
  algorithm becomes a source, the fourth exception to non-negotiable 10, pinned in
  `docs/rfcs/whatwg/`.
  - The writer escapes a name and a file name as the algorithm says: LF as `%0A`, CR as `%0D`
    and `"` as `%22`, and nothing else.
  - The reader hands on a name and a file name as they were sent. `http.multipart.unescape`
    reads those three escapes, for a program that wants the bytes a browser's user typed. A
    `%22` that the user typed reads the same as an escaped `"`, so the call cannot be exact.
  - Beat: the RFCs alone, where the writer refuses a name that holds `"`, CR or LF, and a
    program decodes what a browser sent by a rule that colibri does not state.
- **What the reader refuses**, each with an error of its own:
  - a boundary outside RFC 2046 §5.1.1's syntax;
  - a part with no `Content-Disposition: form-data`, or with no `name` (RFC 7578 §4.2);
  - a `Content-Transfer-Encoding` other than `7bit`, `8bit` and `binary`. RFC 7578 §4.7
    deprecates the field, and a part coded in base64 would otherwise be read as its bytes;
  - a line of a head that ends with a bare LF, and a delimiter that other bytes follow;
  - a head or a count of parts past its limit;
  - a body that ends before its close delimiter.
- **What it leaves to the program.** A nested `multipart/mixed` part, which RFC 7578 §4.3
  deprecates, is reported as one part with its content type, and a program may run a second
  reader over its bytes. The reader checks no charset and no UTF-8, as the query reader checks
  none.
- **Two limits**, in `http.constants.limits`: `multipart_part_head_len_max`, 4,096 bytes, and
  `multipart_parts_max`, 1,000 parts.
- **Urlencoded bodies.** `http.QueryParameters.read` reads one as it reads a query: the URL
  Standard has one parser for both. `http.QueryParameters.write` writes one, after the same
  standard's serializer.
- The alternatives refused:
  - A reader that copies each part's head into storage of its own. The caller's bytes hold the
    head already, and a stream route keeps them until the head is whole.
  - A reader that holds a part's content up to a bound, for small fields. The program knows
    which fields are small, and copies the ones it wants.
  - The whole `source` of the HTML Standard in `docs/rfcs/`, 8.1 MB, for one section of 72
    lines.

**Amended by the owner on 2026-11-29, for design §8 step 82: the reader reads every byte.** The
session put this change to the owner once an upload failed, and the owner told it to finish the
forms work.
- **What failed.** An upload of 32 MiB as a form's file got 413 from a stream route. The router
  joins the bytes that a route kept with the next body event in the entry's
  `request_body_bytes`, and answers 413 past it (decision 163 ruling 6). The reader left one
  byte unread whenever a piece ended with a carriage return, since a delimiter may begin there.
  In that upload it did so 19 times, and each next event held about 16 KiB.
- **The reader holds a part's head itself**, `multipart_part_head_len_max` bytes, and copies each
  byte of a head into it until the blank line. The slices of a `part` event are parts of that
  copy. This takes back two points above: a head is no longer a slice of the caller's bytes, and
  the first alternative refused is now what is built.
- **The reader counts the first bytes of a delimiter and reads them.** When the next bytes show
  that no boundary followed, it hands those bytes on as content, as a slice of its own copy of
  the delimiter. A delimiter holds one carriage return, its first byte, so those bytes begin
  no other delimiter.
- **`next` reads every byte it is given.** `more` says that it read them all and reports
  nothing. A route never calls `keep`, and its entry's `request_body_bytes` holds no byte of an
  upload.
- **A slice of an event is valid until the next call of `next`.**
- **`init` starts a reader in place**, since the reader holds 4,096 bytes for a head.
- The reader still holds no content of a part.
- Cost: a reader is about 4.2 KB, where it was under 100 bytes. A route's `State` holds it, so
  each entry of a router with such a route holds it.
- The alternatives refused:
  - A larger `request_body_bytes`. It must hold the longest body event beside the kept bytes,
    and each entry of the router reserves it. The event's length depends on the program's
    reads, which a route cannot know.
  - The count of a delimiter's first bytes with no copy of a head. Then a route keeps bytes only
    for a head that an event cut, and still needs memory for the next event beside them.

