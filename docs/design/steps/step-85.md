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
