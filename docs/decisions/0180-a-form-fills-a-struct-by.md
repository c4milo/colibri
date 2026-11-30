# Decision 180: a form fills a struct by field name, in `http` and on a route

[All decisions](../decisions.md) · Section: [The h2 connection](../decisions.md#the-h2-connection)

Ruled by the owner on 2026-11-30 (design §8 step 85). The owner asked for "an easy way to get form
field values", multipart ones included. Decision 177 gave a program `http.MultipartReader` and
`http.QueryParameters.read`, and left it to read each part and copy each value itself. That
decision put a route's `.form` struct off to a later step, and named it a step that "can follow on
the same reader". The owner ruled four points:

1. **Both layers.** `http.FormReader(Fields)` fills a struct by field name from a form's body, with
   or without the router. A route's `.form = Fields` uses it, and the route reads the struct with
   `ctx.form(Fields)`, as it reads `.query` with `ctx.query`.
2. **A stream route takes files, and fills the fields.** A stream route may name `.form` too. Its
   text parts fill the struct, and each piece of a file part's content goes to the route's
   `on_file` as it arrives. A function route with `.form` answers 400 to a body that holds a file
   part.
3. **The fields are strings, as `.query`'s are.** A field is `[]const u8`, `?[]const u8`, or has a
   default. `Fields` may also be `http.QueryParameters`, which reads each pair by name with `get`.
   A program parses a number itself.
4. **The values go into `request_body_bytes`.** The router writes each value into the entry's body
   storage, which a function route held the raw body in. A form whose values pass it gets 413, as
   a body past it does today. No limit is added.

## `http.FormReader(Fields)`

- `init(reader, content_type, storage)` reads the request's Content-Type. It takes
  `application/x-www-form-urlencoded`, and `multipart/form-data` with its boundary. Each media type
  compares with no regard to case (RFC 9110 §8.3.1). Any other type is `MediaTypeUnsupported`.
- `next(reader, bytes)` reads the front of the body's bytes as they arrive, and returns how many it
  read and one event, as `MultipartReader.next` does. It writes each value of a field into
  `storage`, and reports no event for it.
  - `file`: the head of a part with a `filename`, even an empty one. Such a part is a file, never a
    field.
  - `file_bytes`: bytes of the file's content. A slice is valid until the next call.
  - `file_end`: the end of the file's content.
  - `more`: the reader read every byte of the input. `end`: the close delimiter arrived.
- `finish(reader)` returns the struct once the body ended. A multipart body cut before its close
  delimiter is `BodyCut`. A field with no default that no pair or part named is `FieldMissing`.
  An absent `?[]const u8` is null.
- The pairs follow the URL Standard's `application/x-www-form-urlencoded` parser, as
  `QueryParameters.read` does: "&" and the first "=" split, "+" is a space, and "%" with two hex
  digits is the byte they name. The reader decodes them as the bytes arrive, so a body split at
  any byte gives the same fields.
- The first pair or part with a field's name fills it, as `QueryParameters.get` returns the first
  value. The reader drops a later one and each one no field names, and writes none of its bytes.
- A value that does not fit `storage` is `NoSpaceLeft`. With `http.QueryParameters`, more than
  `query_parameters_max` pairs is `Full`.
- The reader holds a `MultipartReader`, about 4.2 KB, and for each field its slice.

## The route's `.form`

- **A function route.** The router passes each body event to the reader, and calls the route at the
  body's end, where `ctx.form(Fields)` holds the struct. The route's `request.body` reads as ended,
  since the reader took its bytes. So the table needs `request_header_bytes`, which keeps the
  request's head until that call, and a route with `.form` in a table without it does not compile.
- **A stream route.** `on_request` runs at the head. `on_file` runs with a `server.FormFile` for
  each piece of a file part: its name, its file name, its content type, the bytes, and whether the
  part ended. `on_form` runs once the body ended, where `ctx.form(Fields)` holds the struct. Then
  the router ends a response that the route left open, unless the route declares `next`, as after
  `on_data`. A stream route with `.form` declares no `on_data`, and the compiler refuses one.
- **No middleware's `wrap_body`.** The reader takes the body's bytes as they arrived, so a route
  with `.form` whose chain holds a wrapper does not compile.
- **The stream's window.** A route with `.form` holds no raw byte of the body, so the router opens
  the stream's window to the least of the Content-Length and `.request_body_max` (decision 179
  as amended), as it does for a stream route.
- **What the router answers**, with no call of the route:
  - 415 to a request whose Content-Type is no form (RFC 9110 §15.5.16);
  - 413 to a form whose values pass `request_body_bytes` (§15.5.14), and to a body past the
    route's `.request_body_max` (decision 178);
  - 400 to a body the reader refuses, to a form that lacks a field with no default, and to a file
    part of a function route (§15.5.1).

## Alternatives that lost

- A reader that keeps each part's content up to a bound, as decision 177 refused. The route then
  sets no bound for its fields, and an upload holds memory.
- Values in a limit of each route, beside `request_body_bytes`. It adds a named limit, and a
  function route already holds that storage.
- Typed fields: integers, booleans and enums that the router parses. `.query` would then want the
  same rules, and a program parses its own numbers today.
- `.form` on function routes alone. A form that holds a file then needs the reader by hand.
- A file part that fills a string field. A file can be of any length, so a field that holds one
  bounds an upload by `request_body_bytes`.

Cost: a router whose table has a route with `.form` holds one `http.FormReader` in each entry,
about 4.2 KB and a slice for each field of the largest `Fields`.
