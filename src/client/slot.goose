namespace pg;
import os;

// Where connections live. Goose has no heap, so every connection is a `Slot` in one global array, and the application
// holds a flat `Conn` handle: an index and a generation, so a handle to a freed slot is caught instead of reaching
// another connection. A slot is small (about a kilobyte); its buffers (receive, send, SQL text, parameters, result, error
// text) are `Run`s in the shared pools of src/mem.goose, allocated when first needed and grown as far as the data needs, up
// to the limits in the constants below and in the protocol layer (`RX_BYTES`, `MAX_PARAMS`, `PARAM_BYTES`, `MAX_COLUMNS`,
// `RESULT_BYTES`).
//
// Every coroutine of the connection layer takes only a `Conn`, because a frame that holds a slice of a string literal and
// slices of a global cannot be returned by a combinator (Goose draft 41), which `aukio::timeout` is. The text of a query
// is therefore loaded with `pg::sql` before the coroutine runs, and parameters with the `pg::bind_*` functions.

// The largest SQL text of one statement.
let SQL_BYTES: i64 = 16777216;
// The longest user name, database name, application name and password the login stores.
let NAME_LIMIT: i64 = 63;
// The longest password `pg::login` accepts, in bytes.
let PASSWORD_LIMIT: i64 = 127;
// The longest error or notice message kept (longer ones are cut).
let ERROR_BYTES: i64 = 1024;

// A handle to a connection. Copy it freely; it names a slot in the package's connection array.
struct Conn { index: i64 = -1, generation: i64 = 0 }

// How `pg::connect`, `pg::exec`, `pg::simple` and the other operations end.
enum Status {
    // Done. For a query the result is in the connection (`pg::rows` and friends).
    Ok,
    // The server answered with an ErrorResponse (a failed login, a syntax error, a constraint violation). The connection
    // is usable again, except after a failed login. Read it with `pg::error_sqlstate` and `pg::error_message`.
    Server,
    // The socket failed or could not connect; `pg::io_error` says how. The connection is closed.
    Io,
    // The server sent something this client does not understand, or in the wrong order. The connection is closed.
    Protocol,
    // The login could not finish: the server asked for an authentication method that is not supported, proved it did not
    // know the password, or asked for more SCRAM iterations than allowed. The connection is closed.
    Auth,
    // A message from the server is bigger than the receive buffer, or the result does not fit the result store (then the
    // rows that fit are kept and `pg::truncated` is true; the connection is usable).
    TooLarge,
    // The server closed the connection.
    Closed,
    // The task was asked to stop. The connection is closed because it may be in the middle of an exchange.
    Cancelled,
    // The deadline of `pg::exec_within` or `pg::simple_within` passed. The query was cancelled and the connection closed.
    TimedOut,
    // The call does not fit the connection's state: a query on a connection that is not connected or already busy, a
    // simple query with bound parameters, a missing SQL text.
    Misuse,
}

// The states of a slot.
let SLOT_FREE: u8 = 0;
// Slot state: allocated, not connected.
let SLOT_DISCONNECTED: u8 = 1;
// Slot state: logging in.
let SLOT_CONNECTING: u8 = 2;
// Slot state: connected and waiting for a statement.
let SLOT_IDLE: u8 = 3;
// Slot state: an operation is in flight.
let SLOT_BUSY: u8 = 4;
// Slot state: the connection failed and must be closed.
let SLOT_BROKEN: u8 = 5;
// Slot state: connected, a cursor (`pg::fetch_size`) is open and more rows wait for `pg::fetch`.
let SLOT_CURSOR: u8 = 6;

// Everything one connection owns: socket, buffers, statement, parameters and the last result. The global `slots` array holds them; a `Conn` indexes it.
struct Slot {
    generation: i64,
    state:      u8,
    // Pool membership: the first slot of the pool and the pool's size, or -1; and whether the pool has lent this slot.
    pool_base:   i64,
    pool_size:   i64,
    lent:        bool,
    stream:      aukio::TcpStream,
    addr:        aukio::Addr,
    user:        u8[..63],
    database:    u8[..63],
    application: u8[..63],
    password:    u8[..127],
    sql:         Run,
    sql_len:     i64,
    params:      Params,
    tx:          Run,
    tx_len:      i64,
    rx:          Rx,
    results:     Results,
    scram:       Scram,
    cancel:      u8[..16],
    pid:         i64,
    key:         i64,
    transaction: u8,
    version:     u8[..31],
    io_error:    aukio::Err,
    // The first ErrorResponse of the last operation (its whole body), and the last NoticeResponse.
    failed: bool,
    // Set when a result description did not fit, so the rows that follow are skipped.
    skip_rows:  bool,
    error:      Run,
    error_len:  i64,
    notice:     Run,
    notice_len: i64,
    notices:    i64,
    tag:        u8[..63],
    // The prepared statements of `pg::exec_prepared`: two hashes of the SQL text and parameter types, the text's length and
    // whether the server confirmed the Parse, for each of the `MAX_STATEMENTS` server-side names `s0`, `s1`, and so on.
    prep_hash:  u64[..8],
    prep_check: u64[..8],
    prep_len:   i64[..8],
    prep_ready: bool[..8],
    prep_next:  i64,
    // The entry whose Parse is in flight (registered when ParseComplete arrives), or -1.
    prep_pending: i64,
    // Batched fetching: the rows per batch (0: all at once), whether the exchange in flight is a batched one (it ends with a
    // Flush, so a Sync has to follow the last batch or an error), whether that Sync is due, and whether the last batch
    // ended with PortalSuspended.
    fetch_rows:  i64,
    cursor_mode: bool,
    need_sync:   bool,
    suspended:   bool,
    // The wait queue of a pool, kept in the pool's first slot: the next ticket to hand out, the ticket whose turn it is, and
    // a ring with the last time each waiting ticket looked at the pool (see pool.goose).
    q_next:    i64,
    q_serving: i64,
    // The list (as Aukio numbers wait lists) the waiters of the pool park on; 0 until the first waiter.
    q_list: u32,
    // How many times a woken waiter that was not first in line has passed the wake on since a ticket was last served.
    q_passes: i64,
    q_ring:   Run32,
}

// All connections. Slot 0 stays unused, so a zero handle is never valid.
var slots: Slot[>..] = [];

fn detail_init() {
    if slots.len == 0 { slots.push(Slot { generation: 1, .. }); }
}

// Stops the program with a message: a misused handle is a bug in the application, not something to recover from.
fn detail_fatal(message: const u8[:]) {
    print("aukio-postgres: ", message);
    assert(false);
}

// Stops the program with a message when `c` does not name a live connection.
fn detail_check(c: Conn) {
    if c.index <= 0 || c.index >= slots.len || slots[c.index].state == SLOT_FREE || slots[c.index].generation != c.generation {
        detail_fatal("a closed or empty connection was used");
    }
}

fn detail_reset(i: i64) {
    slots[i].state = SLOT_DISCONNECTED;
    slots[i].stream = aukio::TcpStream {};
    params_clear(slots[i].params);
    slots[i].sql_len = 0;
    slots[i].tx_len = 0;
    rx_clear(slots[i].rx);
    results_clear(slots[i].results);
    slots[i].pid = 0;
    slots[i].key = 0;
    slots[i].transaction = 'I';
    slots[i].version.clear();
    slots[i].io_error = aukio::Err.Ok;
    slots[i].failed = false;
    slots[i].skip_rows = false;
    slots[i].cursor_mode = false;
    slots[i].need_sync = false;
    slots[i].suspended = false;
    slots[i].error_len = 0;
    slots[i].notice_len = 0;
    slots[i].notices = 0;
    slots[i].tag.clear();
    detail_forget_statements(i);
}

// The most statements a connection keeps prepared on the server (`pg::exec_prepared`); the oldest makes room for a new one.
let MAX_STATEMENTS: i64 = 8;

// Forgets the connection's prepared statements: a new session on the server starts with none.
fn detail_forget_statements(i: i64) {
    slots[i].prep_hash.clear();
    slots[i].prep_check.clear();
    slots[i].prep_len.clear();
    slots[i].prep_ready.clear();
    for _ in MAX_STATEMENTS {
        slots[i].prep_hash.push(0);
        slots[i].prep_check.push(0);
        slots[i].prep_len.push(0);
        slots[i].prep_ready.push(false);
    }
    slots[i].prep_next = 0;
    slots[i].prep_pending = -1;
}

// The bytes of the loaded SQL text.
fn detail_sql(i: i64) -> const u8[:] {
    return run_bytes(slots[i].sql)[0..slots[i].sql_len];
}

// The bytes waiting to be sent.
fn detail_tx(i: i64) -> const u8[:] {
    return run_bytes(slots[i].tx)[0..slots[i].tx_len];
}

// Messages are built into this shared buffer and then copied into the connection's send buffer, so no connection holds a
// builder buffer of its own. Nothing waits between building and copying, so two connections never use it at once.
var scratch: u8[>..] = [];

// Moves the message built in `scratch` into the send buffer of slot `i`, replacing what was there.
fn detail_send(i: i64) {
    slots[i].tx_len = run_set(slots[i].tx, scratch[..]);
    scratch.clear();
}

// Gives every buffer of slot `i` back to the pool (the SQL text, which the application loaded, stays).
fn detail_release_buffers(i: i64) {
    rx_free(slots[i].rx);
    run_free(slots[i].tx);
    slots[i].tx_len = 0;
    params_free(slots[i].params);
    results_free(slots[i].results);
    run_free(slots[i].error);
    slots[i].error_len = 0;
    run_free(slots[i].notice);
    slots[i].notice_len = 0;
}

// Makes a new, unconnected connection. Set its address with `pg::server` and its login with `pg::login`, then run
// `pg::connect`. The handle is `Conn { index: -1, .. }` (not valid) when memory for another slot is not available, which
// does not happen in practice; check `pg::valid`.
fn connection() -> Conn {
    detail_init();
    var i = 1;
    while i < slots.len && slots[i].state != SLOT_FREE { i++; }
    if i == slots.len { slots.push(Slot { .. }); }
    slots[i].generation += 1;
    slots[i].pool_base = -1;
    slots[i].pool_size = -1;
    slots[i].lent = false;
    detail_reset(i);
    slots[i].user.clear();
    slots[i].database.clear();
    slots[i].application.clear();
    slots[i].password.clear();
    slots[i].addr = aukio::Addr {};
    run_free(slots[i].sql);
    return Conn { i, slots[i].generation };
}

// True when `c` names a live connection.
fn valid(c: Conn) -> bool {
    return c.index > 0 && c.index < slots.len && slots[c.index].state != SLOT_FREE && slots[c.index].generation == c.generation;
}

// Sets the address of the server. Name resolution is not part of v0.1: use `aukio::parse_addr` or `aukio::addr_v4`.
fn server(c: Conn, addr: aukio::Addr) {
    detail_check(c);
    slots[c.index].addr = addr;
}

fn detail_set<B>(out: B&, text: const u8[:], limit: i64) -> bool {
    if text.len > limit { return false; }
    out.clear();
    for b in text { out.push(b); }
    return true;
}

// Copies `text` into `out`, cut to `limit` bytes.
fn detail_cut<B>(out: B&, text: const u8[:], limit: i64) {
    out.clear();
    var n = text.len;
    if n > limit { n = limit; }
    for i in n { out.push(text[i]); }
}

// Sets the user, the database (empty: the server uses the user name) and the password (empty: none; a server that
// asks for one then fails the login). False when a name is longer than 63 bytes or the password longer than 127; nothing
// changes then. A user and database name containing a zero byte are refused too.
fn login(c: Conn, user: const u8[:], database: const u8[:], password: const u8[:]) -> bool {
    detail_check(c);
    if user.len == 0 || user.len > NAME_LIMIT || database.len > NAME_LIMIT || password.len > PASSWORD_LIMIT { return false; }
    if find_zero(user, 0) >= 0 || find_zero(database, 0) >= 0 || find_zero(password, 0) >= 0 { return false; }
    detail_set(slots[c.index].user, user, NAME_LIMIT);
    detail_set(slots[c.index].database, database, NAME_LIMIT);
    detail_set(slots[c.index].password, password, PASSWORD_LIMIT);
    return true;
}

// Sets the `application_name` the server shows in `pg_stat_activity`. False when longer than 63 bytes or holding a zero.
fn application(c: Conn, name: const u8[:]) -> bool {
    detail_check(c);
    if name.len > NAME_LIMIT || find_zero(name, 0) >= 0 { return false; }
    return detail_set(slots[c.index].application, name, NAME_LIMIT);
}

// Loads the SQL text of the next statement, replacing the last one. For the extended protocol (`pg::exec`) write `$1`,
// `$2` ... where the values bound with `pg::bind_*` go. False, and the old text kept, when the text is longer than
// `SQL_BYTES` or holds a zero byte.
fn sql(c: Conn, text: const u8[:]) -> bool {
    detail_check(c);
    if text.len > SQL_BYTES || find_zero(text, 0) >= 0 { return false; }
    slots[c.index].sql_len = run_set(slots[c.index].sql, text);
    return true;
}

// Forgets every bound parameter.
fn clear_params(c: Conn) {
    detail_check(c);
    params_clear(slots[c.index].params);
}

// Binds the next parameter as text (`text`). Every `bind_*` function returns false when the statement already has
// `MAX_PARAMS` parameters or `PARAM_BYTES` bytes of them; nothing is added then.
fn bind_text(c: Conn, value: const u8[:]) -> bool {
    detail_check(c);
    return add_text(slots[c.index].params, value);
}

// Binds the next parameter with a type OID (`OID_NUMERIC`, `OID_TIMESTAMPTZ`, ...), given as the text PostgreSQL parses.
fn bind_typed(c: Conn, oid: u32, value: const u8[:]) -> bool {
    detail_check(c);
    return add_typed(slots[c.index].params, oid, value);
}

// Binds a 64-bit integer (`int8`).
fn bind_i64(c: Conn, value: i64) -> bool {
    detail_check(c);
    return add_i64(slots[c.index].params, value);
}

// Binds a 32-bit integer (`int4`).
fn bind_i32(c: Conn, value: i32) -> bool {
    detail_check(c);
    return add_i32(slots[c.index].params, value);
}

// Binds a boolean.
fn bind_bool(c: Conn, value: bool) -> bool {
    detail_check(c);
    return add_bool(slots[c.index].params, value);
}

// Binds a 64-bit float (`float8`).
fn bind_f64(c: Conn, value: f64) -> bool {
    detail_check(c);
    return add_f64(slots[c.index].params, value);
}

// Binds binary data (`bytea`).
fn bind_bytes(c: Conn, value: const u8[:]) -> bool {
    detail_check(c);
    return add_bytes(slots[c.index].params, value);
}

// Binds a NULL.
fn bind_null(c: Conn) -> bool {
    detail_check(c);
    return add_null(slots[c.index].params);
}

// ---- What the last operation left behind ----

// True while the connection is connected and not broken.
fn connected(c: Conn) -> bool {
    detail_check(c);
    let s = slots[c.index].state;
    return s == SLOT_IDLE || s == SLOT_BUSY || s == SLOT_CURSOR;
}

// The transaction status the server last reported: `I` idle, `T` in a transaction, `E` in a failed transaction.
fn transaction_status(c: Conn) -> u8 {
    detail_check(c);
    return slots[c.index].transaction;
}

// The server's process id for this session (what `pg::cancel` and `pg_stat_activity` name), 0 before login.
fn backend_pid(c: Conn) -> i64 {
    detail_check(c);
    return slots[c.index].pid;
}

// The server's `server_version` parameter, such as `17.2`; empty before login.
fn server_version(c: Conn) -> const u8[:] {
    detail_check(c);
    return slots[c.index].version[..];
}

// The socket error behind the last `Status.Io`.
fn io_error(c: Conn) -> aukio::Err {
    detail_check(c);
    return slots[c.index].io_error;
}

// Sets how many rows `pg::exec` and `pg::exec_prepared` fetch at a time (0, the default: all of them). With a batch size the
// call returns after the first `rows` rows, `pg::has_more` says whether the statement has more, and `pg::fetch` brings the next
// batch, replacing the rows in the connection; the memory a huge result takes is the size of one batch. The connection
// belongs to the cursor until the last batch, `pg::fetch_close` or `pg::abandon`.
fn fetch_size(c: Conn, rows: i64) {
    detail_check(c);
    slots[c.index].fetch_rows = if rows > 0 { rows } else { 0 };
}

// True while a cursor is open: the last batch was full and the statement has more rows, so `pg::fetch` has something to bring.
fn has_more(c: Conn) -> bool {
    detail_check(c);
    return slots[c.index].state == SLOT_CURSOR;
}

// The number of rows of the last result.
fn rows(c: Conn) -> i64 {
    detail_check(c);
    return slots[c.index].results.rows;
}

// The number of columns of the last result.
fn columns(c: Conn) -> i64 {
    detail_check(c);
    return slots[c.index].results.columns;
}

// True when the last result did not fit the result store, so only the first rows are there.
fn truncated(c: Conn) -> bool {
    detail_check(c);
    return slots[c.index].results.truncated;
}

// Sets the most bytes of row data a result of this connection may hold (default `RESULT_BYTES`); rows beyond it are
// dropped and the operation ends with `Status.TooLarge`. The row data is the DataRow bodies, so it is a little more than
// the text of the cells.
fn result_limit(c: Conn, bytes: i64) {
    detail_check(c);
    slots[c.index].results.limit = bytes;
}

// Empties the last result and gives its memory back to the pool, at once. A connection that holds its result between
// queries keeps the buffers for the next one; call this after reading a big result to let go of them. A pooled
// connection frees any result above `RETAINED_BYTES` by itself when released.
fn result_free(c: Conn) {
    detail_check(c);
    results_free(slots[c.index].results);
}

// The name of column `col`.
fn column_name(c: Conn, col: i64) -> const u8[:] {
    detail_check(c);
    if col < 0 || col >= slots[c.index].results.columns { detail_fatal("a column outside the result was used"); }
    return column_name(slots[c.index].results, col);
}

// The index of the column called `name`, or -1.
fn column_index(c: Conn, name: const u8[:]) -> i64 {
    detail_check(c);
    return column_index(slots[c.index].results, name);
}

// The type OID of column `col`, to compare with `OID_INT8`, `OID_TEXT` and the others.
fn column_type(c: Conn, col: i64) -> u32 {
    detail_check(c);
    if col < 0 || col >= slots[c.index].results.columns { detail_fatal("a column outside the result was used"); }
    return column_type_oid(slots[c.index].results, col);
}

fn detail_cell(c: Conn, row: i64, col: i64) {
    detail_check(c);
    if !(row >= 0 && row < slots[c.index].results.rows && col >= 0 && col < slots[c.index].results.columns) {
        detail_fatal("a row or column outside the result was used");
    }
}

// True when the cell is NULL.
fn is_null(c: Conn, row: i64, col: i64) -> bool {
    detail_cell(c, row, col);
    return is_null(slots[c.index].results, row, col);
}

// The text of a cell, empty for NULL. It is a view into the connection's result store and stays valid until the next
// query on the connection.
fn text(c: Conn, row: i64, col: i64) -> const u8[:] {
    detail_cell(c, row, col);
    return cell_text(slots[c.index].results, row, col);
}

// A cell as a 64-bit integer. False for NULL or text that is not an integer.
fn get_i64(c: Conn, row: i64, col: i64) -> i64, bool {
    detail_cell(c, row, col);
    return cell_i64(slots[c.index].results, row, col);
}

// A cell as a boolean (`t` or `f`).
fn get_bool(c: Conn, row: i64, col: i64) -> bool, bool {
    detail_cell(c, row, col);
    return cell_bool(slots[c.index].results, row, col);
}

// A cell as a 64-bit float.
fn get_f64(c: Conn, row: i64, col: i64) -> f64, bool {
    detail_cell(c, row, col);
    return cell_f64(slots[c.index].results, row, col);
}

// Appends a `bytea` cell's bytes to `out`. False for NULL or text that is not PostgreSQL's hex form.
fn get_bytes(c: Conn, row: i64, col: i64, out: u8[>..]&) -> bool {
    detail_cell(c, row, col);
    if is_null(slots[c.index].results, row, col) { return false; }
    return decode_hex_bytes(cell_text(slots[c.index].results, row, col), out);
}

// The command tag of the last statement, such as `SELECT 3`, `INSERT 0 1` or `BEGIN`.
fn command_tag(c: Conn) -> const u8[:] {
    detail_check(c);
    return slots[c.index].tag[..];
}

// The row count of the last command tag (rows inserted, updated, deleted or selected), or -1 when it has none.
fn rows_affected(c: Conn) -> i64 {
    detail_check(c);
    return tag_rows(slots[c.index].tag[..]);
}

// ---- Errors and notices ----

// A field of the last ErrorResponse: pass one of the `FIELD_*` codes. Empty text and false when the last operation did
// not fail on the server or the field is absent.
fn error_field(c: Conn, code: u8) -> const u8[:], bool {
    detail_check(c);
    if !slots[c.index].failed { return run_bytes(slots[c.index].error)[0..0], false; }
    return error_field(run_bytes(slots[c.index].error)[0..slots[c.index].error_len], code);
}

// The five-character SQLSTATE of the last server error, such as `23505` for a unique violation; empty when there is none.
fn error_sqlstate(c: Conn) -> const u8[:] {
    let t, ok = error_field(c, FIELD_SQLSTATE);
    return t;
}

// The primary message of the last server error.
fn error_message(c: Conn) -> const u8[:] {
    let t, ok = error_field(c, FIELD_MESSAGE);
    return t;
}

// The detail line of the last server error, when it has one.
fn error_detail(c: Conn) -> const u8[:] {
    let t, ok = error_field(c, FIELD_DETAIL);
    return t;
}

// The constraint name of the last server error, when it has one.
fn error_constraint(c: Conn) -> const u8[:] {
    let t, ok = error_field(c, FIELD_CONSTRAINT);
    return t;
}

// How many NoticeResponse messages the connection has received since it was made.
fn notice_count(c: Conn) -> i64 {
    detail_check(c);
    return slots[c.index].notices;
}

// The primary message of the last notice, empty when there has been none.
fn last_notice(c: Conn) -> const u8[:] {
    detail_check(c);
    if slots[c.index].notices == 0 { return run_bytes(slots[c.index].notice)[0..0]; }
    let t, ok = error_field(run_bytes(slots[c.index].notice)[0..slots[c.index].notice_len], FIELD_MESSAGE);
    return t;
}

// ---- Closing ----

// Closes the socket of a connection immediately, without saying goodbye, and marks it unusable until `pg::connect` runs
// again. Use it after `aukio::timeout` dropped a `pg_*` coroutine, whose connection is in an unknown state; `pg::cancel`
// first asks the server to stop the query. Safe to call on a closed connection.
fn abandon(c: Conn) {
    detail_check(c);
    detail_break(c.index);
}

fn detail_break(i: i64) {
    if slots[i].stream.source != 0 { aukio::close(slots[i].stream); }
    slots[i].stream = aukio::TcpStream {};
    if slots[i].state != SLOT_FREE { slots[i].state = SLOT_BROKEN; }
}

// Frees a connection that is closed (after `pg::close` or `pg::abandon`; an open one is closed first without a goodbye).
// The handle is invalid afterwards.
fn free(c: Conn) {
    detail_check(c);
    detail_break(c.index);
    detail_release_buffers(c.index);
    detail_wipe_password(c.index);
    run_free(slots[c.index].sql);
    slots[c.index].sql_len = 0;
    slots[c.index].state = SLOT_FREE;
    slots[c.index].generation += 1;
}

// Overwrites the password of slot `i` with zeros before forgetting it.
fn detail_wipe_password(i: i64) {
    for k in 0..slots[i].password.len { slots[i].password[k] = 0; }
    slots[i].password.clear();
}

// Copies the start of an error or notice body, cut to `ERROR_BYTES`, into `out`, and returns the length. The cut keeps
// the fields that fit whole, so what is stored is always a well-formed body.
fn detail_keep(out: Run&, body: const u8[:]) -> i64 {
    var kept = 0;
    var at = 0;
    while at < body.len && body[at] != 0 {
        let end = find_zero(body, at + 1);
        if end < 0 || kept + (end + 1 - at) + 1 > ERROR_BYTES { break; }
        kept += end + 1 - at;
        at = end + 1;
    }
    run_reserve(out, kept + 1);
    let b = run_bytes(out);
    for k in kept { b[k] = body[k]; }
    b[kept] = 0;
    return kept + 1;
}

// Appends fresh random bytes for a SCRAM nonce to `out`. False when the operating system gave none.
fn detail_random(out: u8[>..]&) -> bool {
    var bytes: u8[18] = [0; 18];
    if !random_bytes(bytes[..]) { return false; }
    for b in bytes { out.push(b); }
    return true;
}

// Seeds the salted-password cache from the operating system the first time a login needs it. When the system gives no
// random bytes the cache stays unseeded and every login derives.
fn detail_scram_seed() {
    if !scram_cache_enabled || scram_cache_seeded { return; }
    var bytes: u8[32] = [0; 32];
    if random_bytes(bytes[..]) { scram_cache_seed(bytes[..]); }
}
