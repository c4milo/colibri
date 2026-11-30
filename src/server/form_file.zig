//! The piece of a form's file part that a stream route's `on_file` gets (decision 180, design §8
//! step 85). The root exports it as `server.FormFile`.
//!
//! A route with `.form` gets each piece of a file part's content as it arrives, and a last call
//! with `end` set and no bytes. The router holds none of the file. The slices are valid during the
//! call alone, so a route copies what it keeps.
pub const FormFile = struct {
    /// The part's `name`: the form field's name, as it was sent (decision 177).
    name: []const u8,
    /// The part's `filename`, which may be empty. It is the sender's choice of bytes, so a route
    /// checks one before it uses it as a path (RFC 7578 §4.2).
    filename: []const u8,
    /// The part's Content-Type, or null when it names none. RFC 7578 §4.4 gives such a file the
    /// type `text/plain`.
    content_type: ?[]const u8,
    /// Bytes of the file's content.
    bytes: []const u8,
    /// Whether the file's content ended. The call that says so carries no bytes.
    end: bool,
};
