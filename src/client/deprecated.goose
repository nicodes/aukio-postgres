// The pre-namespace coroutine names, kept for one release as thin wrappers (a coroutine inside a namespace used to
// generate invalid C, draft 1; Goose 53f6ea2a fixed that). Each forwards to its `pg::` coroutine, and a call from
// another coroutine, or a frame literal, warns with the new name. They are removed in the next minor release.

// Deprecated: use `pg::acquire`, which takes the same arguments and returns the same result.
deprecated "use pg::acquire" coro fn pg_acquire(p: pg::Pool) -> pg::Acquired yield aukio::Waits resume aukio::Event {
    return pg::acquire(p);
}

// Deprecated: use `pg::acquire_within`, which takes the same arguments and returns the same result.
deprecated "use pg::acquire_within" coro fn pg_acquire_within(p: pg::Pool, ms: i64) -> pg::Acquired yield aukio::Waits resume aukio::Event {
    return pg::acquire_within(p, ms);
}

// Deprecated: use `pg::pool_close`, which takes the same arguments and returns the same result.
deprecated "use pg::pool_close" coro fn pg_pool_close(p: pg::Pool) -> pg::Status yield aukio::Waits resume aukio::Event {
    return pg::pool_close(p);
}

// Deprecated: use `pg::connect`, which takes the same arguments and returns the same result.
deprecated "use pg::connect" coro fn pg_connect(c: pg::Conn) -> pg::Status yield aukio::Waits resume aukio::Event {
    return pg::connect(c);
}

// Deprecated: use `pg::fetch`, which takes the same arguments and returns the same result.
deprecated "use pg::fetch" coro fn pg_fetch(c: pg::Conn) -> pg::Status yield aukio::Waits resume aukio::Event {
    return pg::fetch(c);
}

// Deprecated: use `pg::fetch_close`, which takes the same arguments and returns the same result.
deprecated "use pg::fetch_close" coro fn pg_fetch_close(c: pg::Conn) -> pg::Status yield aukio::Waits resume aukio::Event {
    return pg::fetch_close(c);
}

// Deprecated: use `pg::exec`, which takes the same arguments and returns the same result.
deprecated "use pg::exec" coro fn pg_exec(c: pg::Conn) -> pg::Status yield aukio::Waits resume aukio::Event {
    return pg::exec(c);
}

// Deprecated: use `pg::exec_prepared`, which takes the same arguments and returns the same result.
deprecated "use pg::exec_prepared" coro fn pg_exec_prepared(c: pg::Conn) -> pg::Status yield aukio::Waits resume aukio::Event {
    return pg::exec_prepared(c);
}

// Deprecated: use `pg::simple`, which takes the same arguments and returns the same result.
deprecated "use pg::simple" coro fn pg_simple(c: pg::Conn) -> pg::Status yield aukio::Waits resume aukio::Event {
    return pg::simple(c);
}

// Deprecated: use `pg::begin`, which takes the same arguments and returns the same result.
deprecated "use pg::begin" coro fn pg_begin(c: pg::Conn) -> pg::Status yield aukio::Waits resume aukio::Event {
    return pg::begin(c);
}

// Deprecated: use `pg::commit`, which takes the same arguments and returns the same result.
deprecated "use pg::commit" coro fn pg_commit(c: pg::Conn) -> pg::Status yield aukio::Waits resume aukio::Event {
    return pg::commit(c);
}

// Deprecated: use `pg::rollback`, which takes the same arguments and returns the same result.
deprecated "use pg::rollback" coro fn pg_rollback(c: pg::Conn) -> pg::Status yield aukio::Waits resume aukio::Event {
    return pg::rollback(c);
}

// Deprecated: use `pg::cancel`, which takes the same arguments and returns the same result.
deprecated "use pg::cancel" coro fn pg_cancel(c: pg::Conn) -> pg::Status yield aukio::Waits resume aukio::Event {
    return pg::cancel(c);
}

// Deprecated: use `pg::exec_within`, which takes the same arguments and returns the same result.
deprecated "use pg::exec_within" coro fn pg_exec_within(c: pg::Conn, ms: i64) -> pg::Status yield aukio::Waits resume aukio::Event {
    return pg::exec_within(c, ms);
}

// Deprecated: use `pg::simple_within`, which takes the same arguments and returns the same result.
deprecated "use pg::simple_within" coro fn pg_simple_within(c: pg::Conn, ms: i64) -> pg::Status yield aukio::Waits resume aukio::Event {
    return pg::simple_within(c, ms);
}

// Deprecated: use `pg::close`, which takes the same arguments and returns the same result.
deprecated "use pg::close" coro fn pg_close(c: pg::Conn) -> pg::Status yield aukio::Waits resume aukio::Event {
    return pg::close(c);
}
