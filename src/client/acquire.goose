// The pool's coroutine: top level, because a coroutine inside a namespace generates invalid C (draft 1).

// Parks the caller on the wait list of the pool whose first slot is `base` until `pg::release` wakes it or the clock reads
// `until` (nanoseconds of the runtime clock). `Err.Cancelled` when the task was asked to stop.
coro fn pg_detail_park(base: i64, until: i64) -> aukio::Err yield aukio::Waits resume aukio::Event {
    if aukio::detail_take_cancel() { return aukio::Err.Cancelled; }
    let list = aukio::detail_list_of(pg::slots[base].q_list);
    var w = aukio::Waits {};
    w.items.push(aukio::Interest.List { list as u32 });
    w.deadline = until;
    let ev = yield w;
    return if aukio::detail_is_cancel(ev) { aukio::Err.Cancelled } else { aukio::Err.Ok };
}

// Lends a connected, idle connection: an idle one if there is one, a fresh connection if the pool has room, and otherwise
// the first one given back to the task that has waited longest (the pool is fair, first come first served). Give it back
// with `pg::release`. `Status` is `Ok`, or what `pg_connect` returned when a new connection failed, or `Cancelled`, or
// `Misuse` when the pool is not valid or `POOL_QUEUE` tasks already wait. To bound the wait use `pg_acquire_within`; a
// plain `aukio_timeout` around it also works, and the line skips the dropped task after `TICKET_STALE_MS` milliseconds.
coro fn pg_acquire(p: pg::Pool) -> pg::Acquired yield aukio::Waits resume aukio::Event {
    let a = pg_acquire_within(p, 0);
    return a;
}

// As `pg_acquire`, giving up after `ms` milliseconds with `Status.TimedOut` (0: wait as long as it takes). The place in
// line is given up at once.
coro fn pg_acquire_within(p: pg::Pool, ms: i64) -> pg::Acquired yield aukio::Waits resume aukio::Event {
    if !pg::pool_valid(p) { return pg::Acquired { pg::Status.Misuse, pg::Conn {} }; }
    let deadline = if ms > 0 { aukio::now() + ms * 1000000 } else { 0 };
    var ticket = -1;
    loop {
        if ticket >= 0 && pg::detail_ticket_lost(p, ticket) { ticket = -1; }
        var turn = false;
        if ticket < 0 { turn = pg::detail_queue_len(p) == 0; } else { turn = pg::detail_ticket_head(p, ticket); }
        if turn {
            let t = pg::detail_try(p);
            if t.idle >= 0 || t.fresh >= 0 {
                if ticket >= 0 { pg::detail_ticket_done(p, ticket); }
                if t.idle >= 0 { return pg::Acquired { pg::Status.Ok, pg::Conn { t.idle, pg::slots[t.idle].generation } }; }
                let c = pg::Conn { t.fresh, pg::slots[t.fresh].generation };
                let st = pg_connect(c);
                if st != pg::Status.Ok {
                    pg::slots[c.index].lent = false;
                    pg::detail_wake_waiters(p.base);
                    return pg::Acquired { st, pg::Conn {} };
                }
                return pg::Acquired { pg::Status.Ok, c };
            }
        }
        if ticket < 0 {
            ticket = pg::detail_ticket_take(p);
            if ticket < 0 { return pg::Acquired { pg::Status.Misuse, pg::Conn {} }; }
        } else {
            pg::detail_ticket_beat(p, ticket);
            // Woken, but not first in line (the wake went to whoever had been parked longest): pass it on.
            pg::detail_pass_on(p);
        }
        if deadline > 0 && aukio::now() >= deadline {
            pg::detail_ticket_leave(p, ticket);
            return pg::Acquired { pg::Status.TimedOut, pg::Conn {} };
        }
        let e = pg_detail_park(p.base, pg::detail_park_until(p, deadline));
        if e != aukio::Err.Ok {
            pg::detail_ticket_leave(p, ticket);
            return pg::Acquired { pg::Status.Cancelled, pg::Conn {} };
        }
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
