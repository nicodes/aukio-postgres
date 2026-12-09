// The connection layer: top-level coroutines named `pg_*` (a coroutine inside a namespace generates invalid C, draft 1)
// that run the protocol on Aukio streams. Each takes only a `Conn`; everything else lives in the connection's slot, and
// the ordinary functions they call are in step.goose.

// The connection layer: top-level coroutines named `pg_*` (a coroutine inside a namespace generates invalid C, draft 1)
// that run the protocol on Aukio streams. Each takes only a `Conn`; everything else lives in the connection's slot.

// Writes everything in the slot's send buffer and empties it.
coro fn pg_detail_flush(c: pg::Conn) -> pg::Status yield aukio::Waits resume aukio::Event {
    let w = aukio_write_all(pg::slots[c.index].stream, pg::detail_tx(c.index));
    pg::slots[c.index].tx_len = 0;
    if w.err == aukio::Err.Ok { return pg::Status.Ok; }
    if w.err == aukio::Err.Cancelled { return pg::Status.Cancelled; }
    pg::slots[c.index].io_error = w.err;
    return pg::Status.Io;
}

// Waits until a whole message sits at the start of the receive buffer.
coro fn pg_detail_message(c: pg::Conn) -> pg::Status yield aukio::Waits resume aukio::Event {
    loop {
        let f = pg::rx_next(pg::slots[c.index].rx);
        if f.status == pg::FrameStatus.Complete { return pg::Status.Ok; }
        if f.status == pg::FrameStatus.Invalid { return pg::Status.Protocol; }
        if f.status == pg::FrameStatus.TooLarge { return pg::Status.TooLarge; }
        pg::detail_rx_prepare(c, f.size);
        let r = aukio_read(pg::slots[c.index].stream, pg::detail_rx_space(c));
        if r.err == aukio::Err.Cancelled { return pg::Status.Cancelled; }
        if r.err != aukio::Err.Ok {
            pg::slots[c.index].io_error = r.err;
            return pg::Status.Io;
        }
        if r.n == 0 { return pg::Status.Closed; }
        pg::rx_filled(pg::slots[c.index].rx, r.n);
    }
}

// Connects to the address set with `pg::server`, logs in with the credentials set with `pg::login`, and waits until the
// server is ready for the first query. SCRAM-SHA-256, md5 and cleartext passwords are supported (no TLS in v0.1: use a
// private network or the same host). The password is stretched with PBKDF2 right here, which takes a few milliseconds of
// processor time. To bound the whole login, run it under `aukio_timeout` and call `pg::abandon` when it did not finish.
// `Status.Server` carries the server's error (a wrong password is SQLSTATE `28P01`).
coro fn pg_connect(c: pg::Conn) -> pg::Status yield aukio::Waits resume aukio::Event {
    pg::detail_check(c);
    if pg::slots[c.index].state != pg::SLOT_DISCONNECTED && pg::slots[c.index].state != pg::SLOT_BROKEN { return pg::Status.Misuse; }
    pg::detail_reset(c.index);
    pg::slots[c.index].state = pg::SLOT_CONNECTING;
    let o = aukio::tcp_socket(pg::slots[c.index].addr.v6);
    if o.err != aukio::Err.Ok {
        pg::slots[c.index].io_error = o.err;
        return pg::detail_fail(c, pg::Status.Io);
    }
    pg::slots[c.index].stream = o.stream;
    let e = aukio_connect(pg::slots[c.index].stream, pg::slots[c.index].addr);
    if e != aukio::Err.Ok {
        pg::slots[c.index].io_error = e;
        return pg::detail_fail(c, if e == aukio::Err.Cancelled { pg::Status.Cancelled } else { pg::Status.Io });
    }
    aukio::set_nodelay(pg::slots[c.index].stream, true);
    pg::detail_startup(c);
    let first = pg_detail_flush(c);
    if first != pg::Status.Ok { return pg::detail_fail(c, first); }
    loop {
        let m = pg_detail_message(c);
        if m != pg::Status.Ok { return pg::detail_fail(c, m); }
        let step = pg::detail_login_step(c, pg::rx_next(pg::slots[c.index].rx));
        if step.status != pg::Status.Ok { return pg::detail_fail(c, step.status); }
        if step.reply {
            let w = pg_detail_flush(c);
            if w != pg::Status.Ok { return pg::detail_fail(c, w); }
        }
        if step.done {
            pg::slots[c.index].state = pg::SLOT_IDLE;
            return pg::Status.Ok;
        }
    }
}

// Sends what is in the send buffer and reads the server's answer up to ReadyForQuery.
coro fn pg_detail_run(c: pg::Conn) -> pg::Status yield aukio::Waits resume aukio::Event {
    pg::slots[c.index].state = pg::SLOT_BUSY;
    let w = pg_detail_flush(c);
    if w != pg::Status.Ok { return pg::detail_fail(c, w); }
    loop {
        let m = pg_detail_message(c);
        if m != pg::Status.Ok { return pg::detail_fail(c, m); }
        let step = pg::detail_exec_step(c, pg::rx_next(pg::slots[c.index].rx));
        if step.status != pg::Status.Ok { return pg::detail_fail(c, step.status); }
        if step.done {
            pg::slots[c.index].state = if pg::slots[c.index].suspended { pg::SLOT_CURSOR } else { pg::SLOT_IDLE };
            return pg::detail_outcome(c);
        }
        if pg::detail_take_sync(c) {
            let sw = pg_detail_flush(c);
            if sw != pg::Status.Ok { return pg::detail_fail(c, sw); }
        }
    }
}

// The next batch of rows of a cursor opened by `pg_exec` or `pg_exec_prepared` after `pg::fetch_size`. The rows of the
// last batch are replaced. As `pg_exec` otherwise; `pg::has_more` says whether yet another batch waits. `Status.Misuse` when
// no cursor is open.
coro fn pg_fetch(c: pg::Conn) -> pg::Status yield aukio::Waits resume aukio::Event {
    let ready = pg::detail_begin_fetch(c);
    if ready != pg::Status.Ok { return ready; }
    return pg_detail_run(c);
}

// Ends an open cursor before its last batch: the server drops the rest of the statement and the connection is idle again.
// `Status.Misuse` when no cursor is open.
coro fn pg_fetch_close(c: pg::Conn) -> pg::Status yield aukio::Waits resume aukio::Event {
    let ready = pg::detail_begin_close_cursor(c);
    if ready != pg::Status.Ok { return ready; }
    return pg_detail_run(c);
}

// Runs the loaded SQL (`pg::sql`) with the bound parameters (`pg::bind_*`) through the extended protocol: parse, bind,
// describe, execute and sync in one round trip, parameters and results as text. The bound parameters are used up; the
// SQL text stays loaded, so the same statement can run again with new values. Waits for the whole answer. The rows are
// in the connection afterwards (`pg::rows`, `pg::text`, `pg::get_i64` and the others) until the next query.
// `Status.Server` carries a server error (a failed statement leaves the connection usable), `Status.TooLarge` with
// `pg::truncated` a result that did not fit. To bound the time, use `pg_exec_within`, or run this under `aukio_timeout` and
// call `pg_cancel` and `pg::abandon` when it did not finish.
coro fn pg_exec(c: pg::Conn) -> pg::Status yield aukio::Waits resume aukio::Event {
    let ready = pg::detail_begin_op(c, true);
    if ready != pg::Status.Ok { return ready; }
    pg::detail_exec_exchange(c);
    return pg_detail_run(c);
}

// As `pg_exec`, but the statement is prepared on the server the first time this connection sees that SQL text with those
// parameter types, and later calls send only Bind, Describe, Execute and Sync: the server skips parsing and analysis, and
// the client sends less. Up to `MAX_STATEMENTS` statements stay prepared per connection (the oldest makes room), and a
// pooled connection keeps them between checkouts. Use it for statements you run again and again; use `pg_exec` for one-off
// SQL. The results and errors are exactly those of `pg_exec`.
coro fn pg_exec_prepared(c: pg::Conn) -> pg::Status yield aukio::Waits resume aukio::Event {
    let ready = pg::detail_begin_op(c, true);
    if ready != pg::Status.Ok { return ready; }
    pg::detail_prepared_exchange(c);
    return pg_detail_run(c);
}

// Runs the loaded SQL through the simple query protocol: no parameters (it is an error to have bound any), and the text
// may hold several statements separated by semicolons, such as a migration script. When several statements return rows,
// the last result set is the one kept; the command tag is the last statement's. Otherwise as `pg_exec`.
coro fn pg_simple(c: pg::Conn) -> pg::Status yield aukio::Waits resume aukio::Event {
    let ready = pg::detail_begin_op(c, true);
    if ready != pg::Status.Ok { return ready; }
    if pg::slots[c.index].params.count > 0 { return pg::Status.Misuse; }
    pg::detail_simple_exchange(c);
    return pg_detail_run(c);
}

// Starts a transaction (`BEGIN`). The connection then reports `pg::transaction_status` `T`.
coro fn pg_begin(c: pg::Conn) -> pg::Status yield aukio::Waits resume aukio::Event {
    pg::detail_check(c);
    pg::sql(c, "BEGIN");
    return pg_simple(c);
}

// Commits the transaction (`COMMIT`). In a failed transaction the server answers `ROLLBACK`, and the status is `Ok`;
// check `pg::command_tag` when that matters.
coro fn pg_commit(c: pg::Conn) -> pg::Status yield aukio::Waits resume aukio::Event {
    pg::detail_check(c);
    pg::sql(c, "COMMIT");
    return pg_simple(c);
}

// Rolls the transaction back (`ROLLBACK`); also the way out of a failed transaction.
coro fn pg_rollback(c: pg::Conn) -> pg::Status yield aukio::Waits resume aukio::Event {
    pg::detail_check(c);
    pg::sql(c, "ROLLBACK");
    return pg_simple(c);
}

// Asks the server to stop whatever the session of `c` is running, through a second, short-lived connection: the
// PostgreSQL cancel request. It is best effort: the server may have finished already, and it does not report whether it
// acted. The cancelled statement ends with an ErrorResponse (SQLSTATE `57014`) on its own connection, which is why
// `pg_exec_within` calls `pg::abandon` right after instead of reading it. Gives up after a second.
coro fn pg_cancel(c: pg::Conn) -> pg::Status yield aukio::Waits resume aukio::Event {
    pg::detail_check(c);
    if pg::slots[c.index].pid == 0 { return pg::Status.Misuse; }
    let o = aukio::tcp_socket(pg::slots[c.index].addr.v6);
    if o.err != aukio::Err.Ok {
        pg::slots[c.index].io_error = o.err;
        return pg::Status.Io;
    }
    var s = o.stream;
    let t = aukio_timeout(1000, aukio_connect { s, pg::slots[c.index].addr });
    let e = if t.finished { result(t.child) } else { aukio::Err.TimedOut };
    if e != aukio::Err.Ok {
        aukio::close(s);
        pg::slots[c.index].io_error = e;
        return pg::Status.Io;
    }
    pg::slots[c.index].cancel.clear();
    pg::cancel_request(pg::slots[c.index].cancel, pg::slots[c.index].pid, pg::slots[c.index].key);
    let w = aukio_write_all(s, pg::slots[c.index].cancel[..]);
    aukio::shutdown_write(s);
    if w.err == aukio::Err.Ok {
        // The server closes its end once it has the request; wait for that, briefly.
        aukio_timeout(1000, aukio_read { s, pg::slots[c.index].cancel[0..1] });
    }
    aukio::close(s);
    return if w.err == aukio::Err.Ok { pg::Status.Ok } else { pg::Status.Io };
}

// As `pg_exec`, with a deadline in milliseconds. When it passes, the query is cancelled on the server (`pg_cancel`), the
// connection is closed (`pg::abandon`), and `Status.TimedOut` comes back; connect again with `pg_connect` to reuse the
// slot.
coro fn pg_exec_within(c: pg::Conn, ms: i64) -> pg::Status yield aukio::Waits resume aukio::Event {
    let t = aukio_timeout(ms, pg_exec { c });
    if t.finished { return result(t.child); }
    pg_cancel(c);
    pg::abandon(c);
    return pg::Status.TimedOut;
}

// As `pg_simple`, with a deadline in milliseconds, like `pg_exec_within`.
coro fn pg_simple_within(c: pg::Conn, ms: i64) -> pg::Status yield aukio::Waits resume aukio::Event {
    let t = aukio_timeout(ms, pg_simple { c });
    if t.finished { return result(t.child); }
    pg_cancel(c);
    pg::abandon(c);
    return pg::Status.TimedOut;
}

// Ends the session politely (a Terminate message when the connection is idle) and closes the socket. The slot stays
// allocated and can connect again; `pg::free` gives it up.
coro fn pg_close(c: pg::Conn) -> pg::Status yield aukio::Waits resume aukio::Event {
    pg::detail_check(c);
    if pg::slots[c.index].state == pg::SLOT_IDLE {
        pg::detail_terminate(c);
        pg_detail_flush(c);
    }
    pg::detail_break(c.index);
    pg::detail_release_buffers(c.index);
    pg::slots[c.index].state = pg::SLOT_DISCONNECTED;
    return pg::Status.Ok;
}
