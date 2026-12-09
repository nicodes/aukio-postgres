// The pool's coroutine: top level, because a coroutine inside a namespace generates invalid C (draft 1).

// Lends a connected, idle connection: an idle one if there is one, a fresh connection if the pool has room, and otherwise
// the first one given back. Give it back with `pg::release`. `Status` is `Ok`, or what `pg_connect` returned when a new
// connection failed, or `Cancelled`. To bound the wait, run it under `aukio_timeout`; a dropped acquire loses nothing.
coro fn pg_acquire(p: pg::Pool) -> pg::Acquired yield aukio::Waits resume aukio::Event {
    if !pg::pool_valid(p) { return pg::Acquired { pg::Status.Misuse, pg::Conn {} }; }
    // The wait starts short and doubles to a ceiling, so a connection that comes back soon is picked up soon and a long wait
    // costs few wakeups.
    var wait_ns = 100000;
    loop {
        let idle = pg::detail_pool_find(p, pg::SLOT_IDLE);
        if idle >= 0 {
            pg::slots[idle].lent = true;
            return pg::Acquired { pg::Status.Ok, pg::Conn { idle, pg::slots[idle].generation } };
        }
        let fresh = pg::detail_pool_find_unconnected(p);
        if fresh >= 0 {
            pg::slots[fresh].lent = true;
            let c = pg::Conn { fresh, pg::slots[fresh].generation };
            let st = pg_connect(c);
            if st != pg::Status.Ok {
                pg::slots[fresh].lent = false;
                pg::detail_pool_wake(p);
                return pg::Acquired { st, pg::Conn {} };
            }
            return pg::Acquired { pg::Status.Ok, c };
        }
        // Wait for a connection to come back by polling, not on a Notify: a reference in the frame would stop a Puffin handler,
        // whose frame Puffin builds with `default<H>()`, from calling pg_acquire. `pg::release` still wakes the Notify.
        let e = aukio_sleep_ns(wait_ns);
        if wait_ns < 1600000 { wait_ns *= 2; }
        if e != aukio::Err.Ok { return pg::Acquired { pg::Status.Cancelled, pg::Conn {} }; }
    }
}

// Says goodbye to every idle connection of the pool and closes it (`pg_close`); lent connections are left alone, so call
// it after the tasks that use the pool are done. The slots stay reserved and connect again on the next `pg_acquire`;
// `pg::pool_discard` gives them up.
coro fn pg_pool_close(p: pg::Pool) -> pg::Status yield aukio::Waits resume aukio::Event {
    if !pg::pool_valid(p) { return pg::Status.Misuse; }
    for i in p.base..p.base + p.size {
        if !pg::slots[i].lent && pg::slots[i].state == pg::SLOT_IDLE {
            pg_close(pg::Conn { i, pg::slots[i].generation });
        }
    }
    return pg::Status.Ok;
}
