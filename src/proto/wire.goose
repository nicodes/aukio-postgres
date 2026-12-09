namespace pg;

// Byte-level helpers and message framing for the PostgreSQL v3 protocol (protocol version 3.0). A backend message is a
// one-byte kind, a big-endian 32-bit length that counts itself and the body but not the kind, and the body. A frontend
// message is the same, except that the startup, SSL and cancel requests have no kind byte.

// The protocol version the startup message asks for: 3.0.
let PROTOCOL_VERSION: i64 = 196608;
// The request code of a cancel request, sent on a fresh connection (the same as 1234 << 16 | 5678).
let CANCEL_REQUEST_CODE: i64 = 80877102;

// Backend message kinds (the first byte of a message from the server).
let KIND_AUTH: u8 = 'R';
// The message type byte for BackendKeyData.
let KIND_BACKEND_KEY: u8 = 'K';
// The message type byte for ParameterStatus.
let KIND_PARAMETER_STATUS: u8 = 'S';
// The message type byte for ReadyForQuery.
let KIND_READY: u8 = 'Z';
// The message type byte for RowDescription.
let KIND_ROW_DESCRIPTION: u8 = 'T';
// The message type byte for DataRow.
let KIND_DATA_ROW: u8 = 'D';
// The message type byte for CommandComplete.
let KIND_COMMAND_COMPLETE: u8 = 'C';
// The message type byte for ErrorResponse.
let KIND_ERROR: u8 = 'E';
// The message type byte for NoticeResponse.
let KIND_NOTICE: u8 = 'N';
// The message type byte for ParseComplete.
let KIND_PARSE_COMPLETE: u8 = '1';
// The message type byte for BindComplete.
let KIND_BIND_COMPLETE: u8 = '2';
// The message type byte for CloseComplete.
let KIND_CLOSE_COMPLETE: u8 = '3';
// The message type byte for NoData.
let KIND_NO_DATA: u8 = 'n';
// The message type byte for PortalSuspended.
let KIND_PORTAL_SUSPENDED: u8 = 's';
// The message type byte for ParameterDescription.
let KIND_PARAMETER_DESCRIPTION: u8 = 't';
// The message type byte for EmptyQueryResponse.
let KIND_EMPTY_QUERY: u8 = 'I';
// The message type byte for NotificationResponse.
let KIND_NOTIFICATION: u8 = 'A';

// How `frame` found the start of a buffer.
enum FrameStatus {
    // Not enough bytes yet for a whole message: read more.
    Incomplete,
    // A whole message is at the start of the buffer.
    Complete,
    // The length field cannot belong to a message (smaller than its own four bytes).
    Invalid,
    // The message is longer than the largest the caller accepts.
    TooLarge,
}

// What `frame` returns: the status, the message kind, and the total size of the message in bytes, kind byte and length
// included. The body is `buffer[5..size]`.
struct Frame { status: FrameStatus, kind: u8, size: i64 }

// Reads a big-endian 16-bit signed integer at `at`. The caller has checked the range.
fn get_i16(d: const u8[:], at: i64) -> i64 {
    let a: u16 = d[at];
    let b: u16 = d[at + 1];
    let v: u16 = (a << 8) | b;
    let r: i16 = v as! i16;
    return r;
}

// Reads a big-endian 32-bit signed integer at `at`. The caller has checked the range.
fn get_i32(d: const u8[:], at: i64) -> i64 {
    let r: i32 = detail_be32(d, at) as! i32;
    return r;
}

// Looks at the start of `buffer` and says whether a whole backend message is there. `max_size` is the largest message
// the caller can hold, kind byte included.
fn frame(buffer: const u8[:], max_size: i64) -> Frame {
    if buffer.len < 5 { return Frame { FrameStatus.Incomplete, 0, 0 }; }
    let length = get_i32(buffer, 1);
    if length < 4 { return Frame { FrameStatus.Invalid, buffer[0], 0 }; }
    let size = length + 1;
    if size > max_size { return Frame { FrameStatus.TooLarge, buffer[0], size }; }
    if buffer.len < size { return Frame { FrameStatus.Incomplete, buffer[0], size }; }
    return Frame { FrameStatus.Complete, buffer[0], size };
}

// The position of the first zero byte at or after `at`, or -1 when there is none.
fn find_zero(d: const u8[:], at: i64) -> i64 {
    var i = at;
    while i < d.len {
        if d[i] == 0 { return i; }
        i++;
    }
    return -1;
}

// ---- Writing ----

// The functions below append to any growable byte builder: a `u8[>..]`, or a limited `u8[..N]` that the caller has made
// sure is big enough (a limited array aborts when full).

fn detail_put_i16<B>(out: B&, v: i64) {
    out.push((v >> 8) as! u8);
    out.push(v as! u8);
}

fn detail_put_i32<B>(out: B&, v: i64) {
    out.push((v >> 24) as! u8);
    out.push((v >> 16) as! u8);
    out.push((v >> 8) as! u8);
    out.push(v as! u8);
}

fn detail_put_text<B>(out: B&, s: const u8[:]) {
    out.append(s);
}

// Appends `s` and a zero byte.
fn detail_put_cstr<B>(out: B&, s: const u8[:]) {
    out.append(s);
    out.push(0);
}

// Starts a message of `kind` and returns the position to give `detail_end`.
fn detail_begin<B>(out: B&, kind: u8) -> i64 {
    let at = out.len;
    out.push(kind);
    detail_put_i32(out, 0);
    return at;
}

// Starts a message with no kind byte (startup, cancel).
fn detail_begin_untagged<B>(out: B&) -> i64 {
    let at = out.len;
    detail_put_i32(out, 0);
    return at;
}

// Fills in the length of the message that began at `at`, counting everything appended since.
fn detail_end<B>(out: B&, at: i64, tagged: bool) {
    let start = if tagged { at + 1 } else { at };
    let n = out.len - start;
    out[start] = (n >> 24) as! u8;
    out[start + 1] = (n >> 16) as! u8;
    out[start + 2] = (n >> 8) as! u8;
    out[start + 3] = n as! u8;
}

// The size in bytes of a startup message for these names, so a caller with a limited buffer can check it fits.
fn startup_size(user: const u8[:], database: const u8[:], application: const u8[:]) -> i64 {
    var n = 4 + 4 + 5 + user.len + 1 + 16 + 5 + 1;
    if database.len > 0 { n += 9 + database.len + 1; }
    if application.len > 0 { n += 17 + application.len + 1; }
    return n;
}

// Appends the startup message: protocol 3.0, the user, the database (omitted when empty, so the server uses the
// user's name), UTF-8 as the client encoding, and an application name (omitted when empty).
fn startup_message<B>(out: B&, user: const u8[:], database: const u8[:], application: const u8[:]) {
    let at = detail_begin_untagged(out);
    detail_put_i32(out, PROTOCOL_VERSION);
    detail_put_cstr(out, "user");
    detail_put_cstr(out, user);
    if database.len > 0 {
        detail_put_cstr(out, "database");
        detail_put_cstr(out, database);
    }
    detail_put_cstr(out, "client_encoding");
    detail_put_cstr(out, "UTF8");
    if application.len > 0 {
        detail_put_cstr(out, "application_name");
        detail_put_cstr(out, application);
    }
    out.push(0);
    detail_end(out, at, false);
}

// Appends a cancel request: 16 bytes naming the backend process and its secret key. It is sent alone on a new connection.
fn cancel_request<B>(out: B&, pid: i64, key: i64) {
    let at = detail_begin_untagged(out);
    detail_put_i32(out, CANCEL_REQUEST_CODE);
    detail_put_i32(out, pid);
    detail_put_i32(out, key);
    detail_end(out, at, false);
}

// Appends a PasswordMessage ('p') holding `text`: the cleartext password, or the `md5...` string from `md5_password`.
fn password_message<B>(out: B&, text: const u8[:]) {
    let at = detail_begin(out, 'p');
    detail_put_cstr(out, text);
    detail_end(out, at, true);
}

// Appends the first SASL message: the chosen mechanism and the client's first message.
fn sasl_initial_response<B>(out: B&, mechanism: const u8[:], data: const u8[:]) {
    let at = detail_begin(out, 'p');
    detail_put_cstr(out, mechanism);
    detail_put_i32(out, data.len);
    detail_put_text(out, data);
    detail_end(out, at, true);
}

// Appends a later SASL message: the client's final message.
fn sasl_response<B>(out: B&, data: const u8[:]) {
    let at = detail_begin(out, 'p');
    detail_put_text(out, data);
    detail_end(out, at, true);
}

// Appends a simple Query ('Q'): one or more SQL statements in one text.
fn query_message<B>(out: B&, sql: const u8[:]) {
    let at = detail_begin(out, 'Q');
    detail_put_cstr(out, sql);
    detail_end(out, at, true);
}

// Appends a Sync ('S'), which ends an extended-protocol exchange; the server answers ReadyForQuery.
fn sync_message<B>(out: B&) {
    let at = detail_begin(out, 'S');
    detail_end(out, at, true);
}

// Appends a Terminate ('X'): the polite way to end a session.
fn terminate_message<B>(out: B&) {
    let at = detail_begin(out, 'X');
    detail_end(out, at, true);
}

// Appends a Close ('C') of the prepared statement called `name`; the server answers CloseComplete, also when there is none.
fn close_statement_message<B>(out: B&, name: const u8[:]) {
    let at = detail_begin(out, 'C');
    out.push('S');
    detail_put_cstr(out, name);
    detail_end(out, at, true);
}

// Appends a Describe ('D') of the unnamed portal.
fn describe_portal_message<B>(out: B&) {
    let at = detail_begin(out, 'D');
    out.push('P');
    detail_put_cstr(out, "");
    detail_end(out, at, true);
}

// Appends an Execute ('E') of the unnamed portal with no row limit.
fn execute_message<B>(out: B&) {
    execute_rows_message(out, 0);
}

// Appends an Execute ('E') of the unnamed portal that returns at most `max_rows` rows (0: all of them). When more rows
// are left the server answers PortalSuspended and the portal stays open for another Execute, until a Sync.
fn execute_rows_message<B>(out: B&, max_rows: i64) {
    let at = detail_begin(out, 'E');
    detail_put_cstr(out, "");
    detail_put_i32(out, max_rows);
    detail_end(out, at, true);
}

// Appends a Flush ('H'): the server sends what it has so far, without ending the exchange as a Sync does.
fn flush_message<B>(out: B&) {
    let at = detail_begin(out, 'H');
    detail_end(out, at, true);
}
