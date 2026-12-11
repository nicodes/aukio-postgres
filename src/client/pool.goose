namespace pg;

// A small connection pool: a fixed number of slots reserved together, connected on demand and lent out one at a time.
// A task that finds none free waits until another task gives one back. There is no background maintenance: a connection
// that broke is noticed when it is next lent, by the failing query, and the application gives it back with `pg::release`,
// which drops it and lets the next `pg::acquire` connect a fresh one.

// The result buffers a pooled connection keeps when it is given back; a bigger result is freed on release, so an idle
// pool does not hold the memory of its largest queries.
let RETAINED_BYTES: i64 = 4096;

// The most connections one pool holds.
let MAX_POOL: i64 = 64;

// A pool: `size` consecutive slots starting at `base`.
struct Pool { base: i64 = -1, size: i64 = 0 }

// What `pg::acquire` returns: the status and, when it is `Status.Ok`, the lent connection (connected, idle).
struct Acquired { status: Status, conn: Conn }

// Reserves `size` connection slots (1 to `MAX_POOL`) that all connect to `addr` with this login. Never waits and never
// connects; `pg::acquire` does. `Pool { base: -1 }` (not valid, check `pg::pool_valid`) when the size is out of range or the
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

// ---- The wait queue ----
//
// A task that finds no connection takes a ticket and is served in ticket order, so the one that has waited longest gets the
// next connection back; the pool is fair, and the wait of the unluckiest task stays near the wait of the average one. Waiters
// park on an Aukio wait list that `pg::release` wakes, so a connection reaches the next in line without a timer. They do
// not use `aukio::notified`: its frame keeps a reference to the `Notify`, which stops Puffin handlers, whose frames Puffin
// builds with `default<H>()`, from calling `pg::acquire` (Goose draft 55). `pg::detail_park` does what it does with the list
// number as a plain value (it uses Aukio's `detail_` list functions: Aukio has no public wait that takes a number).
// A task that is dropped (an `aukio::timeout` that ran out) cannot say it left, so every waiter also wakes every
// `PARK_MS` milliseconds and writes the time into a ring, and a ticket whose time is older than `TICKET_STALE_MS` is skipped by
// whoever is next in line. `pg::acquire_within` leaves the queue at once when its own time runs out.

// The most tasks that wait for one pool at a time.
let POOL_QUEUE: i64 = 1024;
// How long a waiter may not have polled before the line skips its ticket, in milliseconds.
let TICKET_STALE_MS: i64 = 20;
// How long a parked waiter sleeps at most before it looks again and shows that it is alive, in milliseconds.
let PARK_MS: i64 = 5;

// The runtime clock in milliseconds.
fn detail_now_ms() -> i64 {
    return aukio::now() / 1000000;
}

// What a ring entry holds for a live waiter: the low 30 bits of the poll time in milliseconds, and a mark bit (0 is a ticket
// that left).
fn detail_beat(ms: i64) -> i32 {
    return ((ms & 0x3FFFFFFF) | 0x40000000) as! i32;
}

// How many tasks wait for the pool.
fn detail_queue_len(p: Pool) -> i64 {
    return slots[p.base].q_next - slots[p.base].q_serving;
}

// Takes the next ticket and records that it is looking now. -1 when `POOL_QUEUE` tasks are already waiting.
fn detail_ticket_take(p: Pool) -> i64 {
    if detail_queue_len(p) >= POOL_QUEUE { return -1; }
    run32_reserve(slots[p.base].q_ring, POOL_QUEUE);
    let t = slots[p.base].q_next;
    slots[p.base].q_next = t + 1;
    run32_entries(slots[p.base].q_ring)[t % POOL_QUEUE] = detail_beat(detail_now_ms());
    return t;
}

// Records that ticket `t` looked at the pool now.
fn detail_ticket_beat(p: Pool, t: i64) {
    run32_entries(slots[p.base].q_ring)[t % POOL_QUEUE] = detail_beat(detail_now_ms());
}

// Moves the turn past tickets that left or went stale.
fn detail_ticket_skip(p: Pool) {
    let ring = run32_entries(slots[p.base].q_ring);
    let now = detail_now_ms() & 0x3FFFFFFF;
    while slots[p.base].q_serving < slots[p.base].q_next {
        let at = slots[p.base].q_serving % POOL_QUEUE;
        let e: i64 = ring[at];
        if e != 0 && ((now - (e & 0x3FFFFFFF)) & 0x3FFFFFFF) <= TICKET_STALE_MS { return; }
        ring[at] = 0;
        slots[p.base].q_serving++;
    }
}

// True when it is the turn of ticket `t` (after skipping tickets ahead of it that are gone).
fn detail_ticket_head(p: Pool, t: i64) -> bool {
    detail_ticket_skip(p);
    return slots[p.base].q_serving == t;
}

// True when ticket `t` was passed over (the line judged its holder gone) although the holder is alive, as happens when
// waiters are woken late; the holder then has to queue again at the back.
fn detail_ticket_lost(p: Pool, t: i64) -> bool {
    detail_ticket_skip(p);
    return slots[p.base].q_serving > t;
}

// Ticket `t`, whose turn it was, is done: the next one is up.
fn detail_ticket_done(p: Pool, t: i64) {
    run32_entries(slots[p.base].q_ring)[t % POOL_QUEUE] = 0;
    slots[p.base].q_serving = t + 1;
    slots[p.base].q_passes = 0;
}

// Ticket `t` gives up its place.
fn detail_ticket_leave(p: Pool, t: i64) {
    run32_entries(slots[p.base].q_ring)[t % POOL_QUEUE] = 0;
    detail_ticket_skip(p);
}

// When a waiter with the deadline `deadline` (0: none) should look again at the latest: after `PARK_MS`, or after a
// millisecond when a connection waits that the front of the line does not take (a ticket that is gone but not yet stale).
fn detail_park_until(p: Pool, deadline: i64) -> i64 {
    let wait = if detail_pool_available(p) { 1 } else { PARK_MS };
    let until = aukio::now() + wait * 1000000;
    if deadline > 0 && deadline < until { return deadline; }
    return until;
}

// Wakes the task that has been parked longest in the queue of the pool whose first slot is `base`. Waking all of them
// would keep the run loop busy with tasks that go straight back to sleep, and it polls the network only now and then while
// tasks are ready.
fn detail_wake_waiters(base: i64) {
    if slots[base].q_list != 0 { aukio::detail_list_wake_one(slots[base].q_list as i32); }
}

// Whether a woken waiter that is not first in line should pass the wake on: only while a connection waits and the passes
// since the last ticket was served are fewer than twice the line, so a dead ticket at the front cannot make the others wake
// each other for ever.
fn detail_pass_on(p: Pool) -> bool {
    if !detail_pool_available(p) || slots[p.base].q_passes >= 2 * detail_queue_len(p) { return false; }
    slots[p.base].q_passes++;
    detail_wake_waiters(p.base);
    return true;
}

// True when a connection is there for the next in line: an idle one, or a slot that can connect.
fn detail_pool_available(p: Pool) -> bool {
    return detail_pool_find(p, SLOT_IDLE) >= 0 || detail_pool_find_unconnected(p) >= 0;
}

// What `detail_try` found: the index of a lent idle connection, or of a lent slot that has to connect first, or -1 for both.
struct Taken { idle: i64, fresh: i64 }

// Lends an idle connection if there is one, else a slot that is not connected, else nothing.
fn detail_try(p: Pool) -> Taken {
    let idle = detail_pool_find(p, SLOT_IDLE);
    if idle >= 0 {
        slots[idle].lent = true;
        return Taken { idle, -1 };
    }
    let fresh = detail_pool_find_unconnected(p);
    if fresh >= 0 {
        slots[fresh].lent = true;
        return Taken { -1, fresh };
    }
    return Taken { -1, -1 };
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
// on the next `pg::acquire`. The next task in the queue of `pg::acquire` picks it up on its next look. Never waits.
fn release(c: Conn) {
    detail_check(c);
    if slots[c.index].pool_base <= 0 { detail_fatal("a connection that does not belong to a pool was released"); }
    if !slots[c.index].lent { detail_fatal("a connection that is not lent was released"); }
    if !(slots[c.index].state == SLOT_IDLE && slots[c.index].transaction == 'I') { detail_break(c.index); }
    slots[c.index].lent = false;
    detail_wake_waiters(slots[c.index].pool_base);
    if results_held(slots[c.index].results) > RETAINED_BYTES { results_free(slots[c.index].results); }
}

// Closes every connection of the pool without saying goodbye and releases its slots. The handles and the pool are invalid
// afterwards. Call it when no task uses the pool any more.
fn pool_discard(p: Pool) {
    if !pool_valid(p) { return; }
    for i in p.base..p.base + p.size {
        detail_break(i);
        detail_release_buffers(i);
        if i == p.base {
            run32_free(slots[i].q_ring);
            slots[i].q_next = 0;
            slots[i].q_serving = 0;
            slots[i].q_list = 0;
            slots[i].q_passes = 0;
        }
        detail_wipe_password(i);
        run_free(slots[i].sql);
        slots[i].sql_len = 0;
        slots[i].state = SLOT_FREE;
        slots[i].generation += 1;
        slots[i].pool_base = -1;
    }
}
