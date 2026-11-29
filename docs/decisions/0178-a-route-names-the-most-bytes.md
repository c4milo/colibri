# Decision 178: a route names the most bytes of its request body

[All decisions](../decisions.md) · Section: [The h2 connection](../decisions.md#the-h2-connection)

Ruled by the owner on 2026-11-29, for [#170](https://github.com/c4milo/colibri/issues/170) (design
§8 step 83): "Let callers define per route the max upload limit." The owner asked whether the
router's `request_body_bytes` could serve, and told the session to finish the forms work. A stream route's body had no
limit, so a route that took an upload read as many bytes as a client sent.
- **A route option, `.request_body_max`**, beside `.path` and `.query`. It is a count of bytes,
  as a `u64`.
- **The router answers 413 past it** (RFC 9110 §15.5.14), with no call of the route:
  - at the head, when the request's Content-Length is more than the limit;
  - while the body arrives, once the bytes that arrived pass the limit, for a body that states
    no length.
- **A response whose head went out is cancelled instead**, as for a body past the entry's memory
  (decision 163).
- **A route with no option is as before.** A stream route's body has no limit. A function
  route's body is bounded by the entry's `request_body_bytes`.
- **A function route with the option gets the smaller of the two.**
- **It costs no memory.** The entry holds a count of the bytes that arrived.
- The owner asked whether an existing limit could serve. `request_body_bytes` is the memory
  that each entry of the router reserves, and one number for every route. A limit of 64 MiB
  there would reserve 64 MiB for each request that the router answers at once. The engine has
  no limit of a body's length.
- The alternatives refused:
  - A limit that the route counts itself, in `on_data`. Each route would repeat it, and a
    request that states a longer Content-Length would still be read up to the limit.
  - One limit for the router. Routes differ: a form with no file takes a few kilobytes, and an
    upload takes megabytes.
