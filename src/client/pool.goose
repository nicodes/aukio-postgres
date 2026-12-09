namespace pg;

// A small connection pool: a fixed number of slots reserved together, connected on demand and lent out one at a time.
// A task that finds none free waits until another task gives one back. There is no background maintenance: a connection
// that broke is noticed when it is next lent, by the failing query, and the application gives it back with `pg::release`,
// which drops it and lets the next `pg_acquire` connect a fresh one.

// The result buffers a pooled connection keeps when it is given back; a bigger result is freed on release, so an idle
// pool does not hold the memory of its largest queries.
let RETAINED_BYTES: i64 = 4096;

// The most connections one pool holds.
let MAX_POOL: i64 = 64;

// A pool: `size` consecutive slots starting at `base`.
struct Pool { base: i64 = -1, size: i64 = 0 }

// What `pg_acquire` returns: the status and, when it is `Status.Ok`, the lent connection (connected, idle).
struct Acquired { status: Status, conn: Conn }

// Reserves `size` connection slots (1 to `MAX_POOL`) that all connect to `addr` with this login. Never waits and never
// connects; `pg_acquire` does. `Pool { base: -1 }` (not valid, check `pg::pool_valid`) when the size is out of range or the
// login is refused (see `pg::login`).
fn pool(size: i64, addr: aukio::Addr, user: const u8[:], database: const u8[:], password: const u8[:]) -> Pool {
    if size < 1 || size > MAX_POOL { return Pool {}; }
    var first = connection();
    // The slots are reserved one after another, so they are consecutive only when no freed slot sits in the middle; make
    // sure by taking fresh ones from the end.
    free(first);
    detail_init();
    let base = slots.len;
    for _ in size { slots.push(Slot { .. }); }
    for i in base..base + size {
        slots[i].generation += 1;
        slots[i].pool_base = base;
        slots[i].pool_size = size;
        slots[i].lent = false;
        detail_reset(i);
        slots[i].addr = addr;
        slots[i].user.clear();
        slots[i].database.clear();
        slots[i].application.clear();
        slots[i].password.clear();
        let c = Conn { i, slots[i].generation };
        if !login(c, user, database, password) {
            for k in base..base + size { slots[k].state = SLOT_FREE; }
            return Pool {};
        }
    }
    return Pool { base, size };
}

// True when `p` names a pool made by `pg::pool`.
fn pool_valid(p: Pool) -> bool {
    return p.base > 0 && p.base + p.size <= slots.len && p.size > 0 && slots[p.base].pool_base == p.base;
}

fn detail_pool_find(p: Pool, wanted: u8) -> i64 {
    for i in p.base..p.base + p.size {
        if !slots[i].lent && slots[i].state == wanted { return i; }
    }
    return -1;
}

fn detail_pool_find_unconnected(p: Pool) -> i64 {
    for i in p.base..p.base + p.size {
        if !slots[i].lent && (slots[i].state == SLOT_DISCONNECTED || slots[i].state == SLOT_BROKEN) { return i; }
    }
    return -1;
}

fn detail_pool_wake(p: Pool) {
    aukio::notify_one(slots[p.base].wake);
}

// Sets the `application_name` of every connection of the pool.
fn pool_application(p: Pool, name: const u8[:]) -> bool {
    if !pool_valid(p) { return false; }
    for i in p.base..p.base + p.size {
        if !application(Conn { i, slots[i].generation }, name) { return false; }
    }
    return true;
}

// Gives a connection back to its pool. One that is idle and outside a transaction goes back as it is; one that is broken,
// busy (a query was dropped) or inside a transaction is closed, because it cannot be trusted, and its slot connects afresh
// on the next `pg_acquire`. Wakes a task waiting in `pg_acquire`. Never waits.
fn release(c: Conn) {
    detail_check(c);
    if slots[c.index].pool_base <= 0 { detail_fatal("a connection that does not belong to a pool was released"); }
    if !slots[c.index].lent { detail_fatal("a connection that is not lent was released"); }
    if !(slots[c.index].state == SLOT_IDLE && slots[c.index].transaction == 'I') { detail_break(c.index); }
    slots[c.index].lent = false;
    if results_held(slots[c.index].results) > RETAINED_BYTES { results_free(slots[c.index].results); }
    detail_pool_wake(Pool { slots[c.index].pool_base, slots[c.index].pool_size });
}

// Closes every connection of the pool without saying goodbye and releases its slots. The handles and the pool are invalid
// afterwards. Call it when no task uses the pool any more.
fn pool_discard(p: Pool) {
    if !pool_valid(p) { return; }
    for i in p.base..p.base + p.size {
        detail_break(i);
        detail_release_buffers(i);
        run_free(slots[i].sql);
        slots[i].sql_len = 0;
        slots[i].state = SLOT_FREE;
        slots[i].generation += 1;
        slots[i].pool_base = -1;
    }
}
