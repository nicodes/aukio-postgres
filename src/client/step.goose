namespace pg;

// What the connection layer's coroutines delegate to ordinary functions: they decode a message, update the slot and say what to do
// next, so no slice of a receive buffer is ever held across a wait.

// Leaves the connection unusable after a failure that may have left an exchange half done, and passes `status` on.
fn detail_fail(c: Conn, status: Status) -> Status {
    detail_break(c.index);
    return status;
}

// What one received message asks the running operation to do next.
struct Step { status: Status, done: bool, reply: bool }

// The body of the complete message `f` at the start of the connection's receive buffer.
fn detail_body(c: Conn, f: Frame) -> const u8[:] {
    return rx_body(slots[c.index].rx, f);
}

// Handles the messages that may arrive at any time. Returns true when it consumed `kind`.
fn detail_async(c: Conn, kind: u8, body: const u8[:]) -> bool {
    if kind == KIND_NOTICE {
        if error_body_valid(body) {
            slots[c.index].notice_len = detail_keep(slots[c.index].notice, body);
            slots[c.index].notices++;
        }
        return true;
    }
    if kind == KIND_PARAMETER_STATUS {
        let name_end = find_zero(body, 0);
        if name_end >= 0 && body[..name_end] == "server_version" {
            let value_end = find_zero(body, name_end + 1);
            if value_end >= 0 {
                let value = body[name_end + 1..value_end];
                if value.len <= 31 { detail_set(slots[c.index].version, value, 31); }
            }
        }
        return true;
    }
    return kind == KIND_NOTIFICATION;
}

// Reads an ErrorResponse into the connection. Returns false for a malformed one.
fn detail_server_error(c: Conn, body: const u8[:]) -> bool {
    if !error_body_valid(body) { return false; }
    if !slots[c.index].failed {
        slots[c.index].error_len = detail_keep(slots[c.index].error, body);
        slots[c.index].failed = true;
    }
    return true;
}

// Answers one authentication request during login, filling the send buffer when a reply is due.
fn detail_auth(c: Conn, body: const u8[:]) -> Step {
    let a, ok = parse_auth(body);
    if !ok { return Step { Status.Protocol, false, false }; }
    if a.code == AUTH_OK { return Step { Status.Ok, false, false }; }
    if a.code == AUTH_CLEARTEXT {
        password_message(scratch, slots[c.index].password[..]);
        detail_send(c.index);
        return Step { Status.Ok, false, true };
    }
    if a.code == AUTH_MD5 {
        let hashed = md5_password(slots[c.index].user[..], slots[c.index].password[..], a.salt[..]);
        password_message(scratch, hashed[..]);
        detail_send(c.index);
        return Step { Status.Ok, false, true };
    }
    if a.code == AUTH_SASL {
        if !sasl_offers(body[4..], SCRAM_MECHANISM) { return Step { Status.Auth, false, false }; }
        var first:  u8[>..] = [];
        var random: u8[>..] = [];
        if !detail_random(random) { return Step { Status.Auth, false, false }; }
        scram_start(slots[c.index].scram, random[..], first);
        sasl_initial_response(scratch, SCRAM_MECHANISM, first[..]);
        detail_send(c.index);
        return Step { Status.Ok, false, true };
    }
    if a.code == AUTH_SASL_CONTINUE {
        var out: u8[>..] = [];
        detail_scram_seed();
        if !scram_continue(slots[c.index].scram, slots[c.index].password[..], body[4..], out) { return Step { Status.Auth, false, false }; }
        if out.len > 1024 { return Step { Status.Auth, false, false }; }
        sasl_response(scratch, out[..]);
        detail_send(c.index);
        return Step { Status.Ok, false, true };
    }
    if a.code == AUTH_SASL_FINAL {
        if !scram_finish(slots[c.index].scram, body[4..]) { return Step { Status.Auth, false, false }; }
        return Step { Status.Ok, false, false };
    }
    return Step { Status.Auth, false, false };
}

// Takes one message of the login exchange from the receive buffer and decides what to do.
fn detail_login_step(c: Conn, f: Frame) -> Step {
    let body = detail_body(c, f);
    var step = Step { Status.Ok, false, false };
    if f.kind == KIND_AUTH {
        step = detail_auth(c, body);
    } else if f.kind == KIND_ERROR {
        step = Step { if detail_server_error(c, body) { Status.Server } else { Status.Protocol }, false, false };
    } else if f.kind == KIND_BACKEND_KEY {
        let k, ok = parse_backend_key(body);
        if !ok { step.status = Status.Protocol; } else { slots[c.index].pid = k.pid; slots[c.index].key = k.key; }
    } else if f.kind == KIND_READY {
        let t, ok = parse_ready(body);
        if !ok { step.status = Status.Protocol; } else { slots[c.index].transaction = t; step.done = true; }
    } else if !detail_async(c, f.kind, body) {
        step.status = Status.Protocol;
    }
    rx_consume(slots[c.index].rx, f);
    return step;
}

// Takes one message of a query's answer from the receive buffer and decides what to do.
fn detail_exec_step(c: Conn, f: Frame) -> Step {
    let body = detail_body(c, f);
    var step = Step { Status.Ok, false, false };
    if f.kind == KIND_ROW_DESCRIPTION {
        slots[c.index].skip_rows = false;
        let d = results_columns(slots[c.index].results, body);
        if d == Decode.Malformed {
            step.status = Status.Protocol;
        } else if d == Decode.Full {
            slots[c.index].results.truncated = true;
            slots[c.index].skip_rows = true;
        }
    } else if f.kind == KIND_DATA_ROW {
        if !slots[c.index].skip_rows {
            let d = results_row(slots[c.index].results, body);
            if d == Decode.Malformed { step.status = Status.Protocol; }
        }
    } else if f.kind == KIND_COMMAND_COMPLETE {
        let end = find_zero(body, 0);
        if end != body.len - 1 {
            step.status = Status.Protocol;
        } else {
            detail_cut(slots[c.index].tag, body[..end], 63);
        }
        // A batched exchange ends with a Flush: the Sync that closes it goes out now.
        if slots[c.index].cursor_mode { slots[c.index].need_sync = true; }
    } else if f.kind == KIND_PORTAL_SUSPENDED {
        // The batch is full and the portal stays open (only a batched exchange asks for it; elsewhere it is ignored).
        if slots[c.index].cursor_mode {
            slots[c.index].suspended = true;
            step.done = true;
        }
    } else if f.kind == KIND_ERROR {
        if !detail_server_error(c, body) { step.status = Status.Protocol; }
        if slots[c.index].cursor_mode { slots[c.index].need_sync = true; }
    } else if f.kind == KIND_READY {
        let t, ok = parse_ready(body);
        if !ok { step.status = Status.Protocol; } else { slots[c.index].transaction = t; step.done = true; }
    } else if f.kind == KIND_PARSE_COMPLETE {
        if slots[c.index].prep_pending >= 0 {
            slots[c.index].prep_ready[slots[c.index].prep_pending] = true;
            slots[c.index].prep_pending = -1;
        }
    } else if f.kind == KIND_BIND_COMPLETE || f.kind == KIND_CLOSE_COMPLETE || f.kind == KIND_NO_DATA
        || f.kind == KIND_EMPTY_QUERY || f.kind == KIND_PARAMETER_DESCRIPTION {
        // Nothing to keep.
    } else if !detail_async(c, f.kind, body) {
        step.status = Status.Protocol;
    }
    rx_consume(slots[c.index].rx, f);
    return step;
}

// Handles every complete message in the receive buffer, one after the other, until the buffer holds only part of one or
// a message ends the operation (or asks for a Sync, or is a violation). A long result then costs one pass through this loop
// per read, not one trip through the coroutine per row.
fn detail_exec_batch(c: Conn) -> Step {
    var step = Step { Status.Ok, false, false };
    loop {
        let f = rx_next(slots[c.index].rx);
        if f.status != FrameStatus.Complete { return step; }
        step = detail_exec_step(c, f);
        if step.status != Status.Ok || step.done || slots[c.index].need_sync { return step; }
    }
}

// How a finished exchange reads to the caller: a server error first, then a result that did not fit.
fn detail_outcome(c: Conn) -> Status {
    if slots[c.index].failed { return Status.Server; }
    if slots[c.index].results.truncated { return Status.TooLarge; }
    return Status.Ok;
}

// Takes the unsolicited messages (notices, parameter changes, notifications) that arrived between two exchanges out of the
// receive buffer. False when anything else is waiting there: the server sent something nobody asked for, which would
// otherwise be taken for the answer to the next query.
fn detail_drain(c: Conn) -> bool {
    loop {
        let f = rx_next(slots[c.index].rx);
        if f.status == FrameStatus.Incomplete { return true; }
        if f.status != FrameStatus.Complete { return false; }
        if !detail_async(c, f.kind, detail_body(c, f)) { return false; }
        rx_consume(slots[c.index].rx, f);
    }
}

// Checks the state and clears the last operation's leftovers. `Status.Ok` when the connection may start an exchange.
fn detail_begin_op(c: Conn, need_sql: bool) -> Status {
    detail_check(c);
    if slots[c.index].state != SLOT_IDLE { return Status.Misuse; }
    if need_sql && slots[c.index].sql_len == 0 { return Status.Misuse; }
    slots[c.index].notice_len = 0;
    slots[c.index].notices = 0;
    if !detail_drain(c) { return detail_fail(c, Status.Protocol); }
    results_clear(slots[c.index].results);
    slots[c.index].failed = false;
    slots[c.index].skip_rows = false;
    slots[c.index].tag.clear();
    slots[c.index].tx_len = 0;
    slots[c.index].prep_pending = -1;
    slots[c.index].suspended = false;
    slots[c.index].need_sync = false;
    slots[c.index].cursor_mode = false;
    return Status.Ok;
}

// Two independent 64-bit hashes of a statement's SQL text and parameter types: what `pg::exec_prepared` recognises a
// statement by. (The text itself is not kept, which would cost `SQL_BYTES` per statement and connection.)
fn detail_statement_hashes(sql: const u8[:], p: const Params&) -> u64, u64 {
    var h1: u64 = 0xcbf29ce484222325;
    var h2: u64 = 0x9e3779b97f4a7c15;
    for b in sql {
        h1 = (h1 ^ b) * 0x100000001b3;
        h2 = (h2 + b + 1) * 0x9e3779b97f4a7c15;
        h2 ^= h2 >> 29;
    }
    let d = run_bytes(p.buf);
    var o = 0;
    for i in p.count {
        let oid: u64 = detail_be32(d, o);
        let size = get_i32(d, o + 4);
        o += 8 + (if size > 0 { size } else { 0 });
        h1 = (h1 ^ oid) * 0x100000001b3;
        h2 = (h2 + oid + 7) * 0x9e3779b97f4a7c15;
        h2 ^= h2 >> 29;
    }
    return h1, h2;
}

// The server-side name of statement entry `i`: `s0` to `s7`.
fn detail_statement_name(i: i64) -> u8[2] {
    return ['s', ('0' + i) as! u8];
}

// Builds the extended exchange for the loaded SQL and parameters into the send buffer, preparing the statement on the
// server when this connection has not yet (and evicting the oldest prepared one when all `MAX_STATEMENTS` are used).
fn detail_prepared_exchange(c: Conn) {
    let h1, h2 = detail_statement_hashes(detail_sql(c.index), slots[c.index].params);
    let n = slots[c.index].sql_len;
    var at = -1;
    for i in MAX_STATEMENTS {
        if slots[c.index].prep_ready[i] && slots[c.index].prep_len[i] == n && slots[c.index].prep_hash[i] == h1 && slots[c.index].prep_check[i] == h2 {
            at = i;
        }
    }
    if at >= 0 {
        let name = detail_statement_name(at);
        bind_named_message(scratch, name[..], slots[c.index].params);
    } else {
        at = slots[c.index].prep_next;
        slots[c.index].prep_next = (at + 1) % MAX_STATEMENTS;
        let name = detail_statement_name(at);
        if slots[c.index].prep_ready[at] { close_statement_message(scratch, name[..]); }
        slots[c.index].prep_ready[at] = false;
        slots[c.index].prep_hash[at] = h1;
        slots[c.index].prep_check[at] = h2;
        slots[c.index].prep_len[at] = n;
        slots[c.index].prep_pending = at;
        parse_named_message(scratch, name[..], detail_sql(c.index), slots[c.index].params);
        bind_named_message(scratch, name[..], slots[c.index].params);
    }
    describe_portal_message(scratch);
    detail_execute_tail(c);
    params_clear(slots[c.index].params);
    detail_send(c.index);
}

// Ends the exchange being built: an Execute for all rows and a Sync, or an Execute for one batch and a Flush when the
// connection fetches in batches (the Sync comes after the last batch).
fn detail_execute_tail(c: Conn) {
    if slots[c.index].fetch_rows > 0 {
        execute_rows_message(scratch, slots[c.index].fetch_rows);
        flush_message(scratch);
        slots[c.index].cursor_mode = true;
    } else {
        execute_message(scratch);
        sync_message(scratch);
        slots[c.index].cursor_mode = false;
    }
}

// Builds the Execute and Flush of the next batch of an open cursor. `Status.Misuse` when no cursor is open.
fn detail_begin_fetch(c: Conn) -> Status {
    detail_check(c);
    if slots[c.index].state != SLOT_CURSOR { return Status.Misuse; }
    results_clear_rows(slots[c.index].results);
    slots[c.index].suspended = false;
    slots[c.index].notice_len = 0;
    slots[c.index].notices = 0;
    scratch.clear();
    execute_rows_message(scratch, slots[c.index].fetch_rows);
    flush_message(scratch);
    detail_send(c.index);
    return Status.Ok;
}

// Builds the Sync that closes an open cursor early. `Status.Misuse` when no cursor is open.
fn detail_begin_close_cursor(c: Conn) -> Status {
    detail_check(c);
    if slots[c.index].state != SLOT_CURSOR { return Status.Misuse; }
    slots[c.index].suspended = false;
    slots[c.index].cursor_mode = false;
    scratch.clear();
    sync_message(scratch);
    detail_send(c.index);
    return Status.Ok;
}

// When the batched exchange ended (CommandComplete) or failed, builds the Sync that closes it into the send buffer and
// says so.
fn detail_take_sync(c: Conn) -> bool {
    if !slots[c.index].need_sync { return false; }
    slots[c.index].need_sync = false;
    slots[c.index].cursor_mode = false;
    scratch.clear();
    sync_message(scratch);
    detail_send(c.index);
    return true;
}

// Builds the extended exchange for the loaded SQL and parameters into the send buffer, preparing nothing on the server.
fn detail_exec_exchange(c: Conn) {
    parse_message(scratch, detail_sql(c.index), slots[c.index].params);
    bind_message(scratch, slots[c.index].params);
    describe_portal_message(scratch);
    detail_execute_tail(c);
    params_clear(slots[c.index].params);
    detail_send(c.index);
}

// Builds the simple-protocol query for the loaded SQL into the send buffer.
fn detail_simple_exchange(c: Conn) {
    query_message(scratch, detail_sql(c.index));
    detail_send(c.index);
}

// Builds the Terminate message into the send buffer.
fn detail_terminate(c: Conn) {
    terminate_message(scratch);
    detail_send(c.index);
}

// Builds the startup message into the send buffer.
fn detail_startup(c: Conn) {
    startup_message(scratch, slots[c.index].user[..], slots[c.index].database[..], slots[c.index].application[..]);
    detail_send(c.index);
}

// Makes room in the receive buffer for the message in progress (`size` bytes, 0 when not known yet).
fn detail_rx_prepare(c: Conn, size: i64) {
    rx_prepare(slots[c.index].rx, size);
}

// The free bytes of the receive buffer, for the next read.
fn detail_rx_space(c: Conn) -> u8[:] {
    return rx_space(slots[c.index].rx);
}
