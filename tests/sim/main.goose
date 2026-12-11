// The connection layer against a scripted backend (fake.goose) on Aukio's simulation backend: every login method, the
// simple and the extended query protocol, typed parameters and results, transactions, server errors and notices,
// limits, timeouts with cancellation, the pool, and the same under injected faults. Runs on every system with no
// database.
import aukio from "github.com/nicodes/aukio@v0.5.0";
import aukio_postgres from "../..";
import platform.aukio;
import support from "../support";
import fake;

let PORT: u16 = 5432;
var long_text: u8[5000] = [97; 5000];

fn connect_to(user: const u8[:], password: const u8[:]) -> pg::Conn {
    let c = pg::connection();
    pg::server(c, aukio::localhost_v4(PORT));
    pg::login(c, user, "shop", password);
    pg::application(c, "sim-test");
    return c;
}

fn name_of(s: pg::Status) -> const u8[:] {
    return match s {
        Ok => "Ok", Server => "Server", Io => "Io", Protocol => "Protocol", Auth => "Auth", TooLarge => "TooLarge",
        Closed => "Closed", Cancelled => "Cancelled", TimedOut => "TimedOut", Misuse => "Misuse",
    };
}

fn check_status(name: const u8[:], got: pg::Status, want: pg::Status) {
    if got == want {
        print("ok ", name);
    } else {
        print("FAIL ", name, " got ", name_of(got), " want ", name_of(want));
        failures++;
    }
}

// ---- Login ----

coro fn login_as(user: const u8[:], password: const u8[:]) -> i64 yield aukio::Waits resume aukio::Event {
    let c = connect_to(user, password);
    let st = pg::connect(c);
    var code = 0;
    if st == pg::Status.Ok {
        code = 1;
        check("login: connected", pg::connected(c));
        check_text("login: server version", pg::server_version(c), "17.2 (fake)");
        check_int("login: backend pid", pg::backend_pid(c), FK_PID);
        check("login: idle", pg::transaction_status(c) == 'I');
        pg::close(c);
    } else if st == pg::Status.Server {
        code = 2;
        check_text("login: sqlstate", pg::error_sqlstate(c), "28P01");
    } else if st == pg::Status.Auth {
        code = 3;
    } else if st == pg::Status.Protocol {
        code = 4;
    } else if st == pg::Status.TooLarge {
        code = 5;
    }
    pg::free(c);
    return code;
}

// ---- Queries ----

coro fn queries() -> i64 yield aukio::Waits resume aukio::Event {
    let c = connect_to("alice", "secret");
    let r1 = pg::connect(c);
    check_status("queries: connect", r1, pg::Status.Ok);

    // Simple protocol.
    pg::sql(c, "SELECT 1");
    let r2 = pg::simple(c);
    check_status("simple: select", r2, pg::Status.Ok);
    check_int("simple: rows", pg::rows(c), 1);
    check_int("simple: columns", pg::columns(c), 1);
    check_text("simple: column name", pg::column_name(c, 0), "?column?");
    check_text("simple: text", pg::text(c, 0, 0), "1");
    check_text("simple: tag", pg::command_tag(c), "SELECT 1");
    check_int("simple: rows affected", pg::rows_affected(c), 1);
    let n, ok = pg::get_i64(c, 0, 0);
    check("simple: get_i64", ok && n == 1);

    pg::sql(c, "SELECT 1; SELECT 2");
    let r3 = pg::simple(c);
    check_status("simple: two statements", r3, pg::Status.Ok);
    check_text("simple: last result set wins", pg::column_name(c, 0), "b");
    check_text("simple: last result set value", pg::text(c, 0, 0), "2");

    // Extended protocol with typed parameters.
    pg::sql(c, "ECHO");
    pg::bind_i64(c, -42);
    pg::bind_text(c, "it's");
    pg::bind_null(c);
    let r4 = pg::exec(c);
    check_status("extended: echo", r4, pg::Status.Ok);
    check_int("extended: parameters seen", fk_params_seen, 3);
    check_text("extended: first parameter", fk_param0[..], "-42");
    check_text("extended: second parameter", fk_param1[..], "it's");
    check("extended: null parameter", fk_param2_null);
    check_int("extended: column types", pg::column_type(c, 0), pg::OID_INT8);
    check_text("extended: echoed text", pg::text(c, 0, 1), "it's");
    check("extended: null result", pg::is_null(c, 0, 2));
    check_int("extended: column index", pg::column_index(c, "t"), 1);
    // Run the same SQL again: it stays loaded, the parameters do not.
    pg::bind_i64(c, 7);
    pg::bind_text(c, "again");
    let r5 = pg::exec(c);
    check_status("extended: again", r5, pg::Status.Ok);
    check_text("extended: again first parameter", fk_param0[..], "7");
    check_int("extended: again parameter count", fk_params_seen, 2);

    // Prepared statements: parsed once per connection, then only Bind and Execute; the results are the same.
    let parses0 = fk_parses;
    pg::sql(c, "ECHO");
    pg::bind_i64(c, 5);
    pg::bind_text(c, "first");
    let pr1 = pg::exec_prepared(c);
    check_status("prepared: first call", pr1, pg::Status.Ok);
    check_int("prepared: first call sends a Parse", fk_parses - parses0, 1);
    check_text("prepared: first call parameter", fk_param0[..], "5");
    check_text("prepared: first call result", pg::text(c, 0, 1), "first");
    pg::bind_i64(c, 6);
    pg::bind_text(c, "second");
    let pr2 = pg::exec_prepared(c);
    check_status("prepared: second call", pr2, pg::Status.Ok);
    check_int("prepared: second call sends no Parse", fk_parses - parses0, 1);
    check_text("prepared: second call parameter", fk_param0[..], "6");
    check_text("prepared: second call result", pg::text(c, 0, 1), "second");
    pg::sql(c, "ROWS");
    let pr3 = pg::exec_prepared(c);
    check_status("prepared: other statement", pr3, pg::Status.Ok);
    check_int("prepared: other statement sends a Parse", fk_parses - parses0, 2);
    check_int("prepared: other statement rows", pg::rows(c), 3);
    let pr4 = pg::exec_prepared(c);
    check_int("prepared: other statement again sends no Parse", fk_parses - parses0, 2);
    pg::sql(c, "ECHO");
    pg::bind_typed(c, pg::OID_INT4, "9");
    pg::bind_text(c, "typed");
    let pr5 = pg::exec_prepared(c);
    check_status("prepared: same text, other types", pr5, pg::Status.Ok);
    check_int("prepared: other parameter types sends a Parse", fk_parses - parses0, 3);
    // Nine more statements than the cache holds: the oldest are closed on the server and prepared again when used.
    let closes0 = fk_closes;
    for k in 8 {
        pg::sql(c, "ECHO");
        pg::bind_typed(c, (1000 + k) as! u32, "x");
        pg::bind_text(c, "evict");
        let pe = pg::exec_prepared(c);
        check_status("prepared: eviction round", pe, pg::Status.Ok);
    }
    check("prepared: evicted statements were closed", fk_closes - closes0 >= 3);
    let parses1 = fk_parses;
    pg::sql(c, "ECHO");
    pg::bind_i64(c, 5);
    pg::bind_text(c, "first");
    let pr6 = pg::exec_prepared(c);
    check_status("prepared: evicted statement works again", pr6, pg::Status.Ok);
    check_int("prepared: evicted statement is parsed again", fk_parses - parses1, 1);
    // A failed statement is not remembered as prepared.
    pg::sql(c, "SELEC 1");
    let pr7 = pg::exec_prepared(c);
    check_status("prepared: syntax error", pr7, pg::Status.Server);
    let parses2 = fk_parses;
    let pr8 = pg::exec_prepared(c);
    check_int("prepared: failed statement is parsed again", fk_parses - parses2, 1);

    // Typed results.
    pg::sql(c, "ROWS");
    let r6 = pg::exec(c);
    check_status("rows: select", r6, pg::Status.Ok);
    check_int("rows: count", pg::rows(c), 3);
    check_text("rows: name", pg::text(c, 1, 1), "grace");
    let id, idok = pg::get_i64(c, 2, 0);
    check("rows: i64", idok && id == 3);
    let flag, flagok = pg::get_bool(c, 0, 2);
    check("rows: bool true", flagok && flag);
    let flag2, flag2ok = pg::get_bool(c, 1, 2);
    check("rows: bool false", flag2ok && !flag2);
    check("rows: null note", pg::is_null(c, 1, 3));
    check("rows: empty text is not null", !pg::is_null(c, 2, 3) && pg::text(c, 2, 3).len == 0);
    check_int("rows: column type bool", pg::column_type(c, 2), pg::OID_BOOL);

    // Commands.
    pg::sql(c, "INSERT");
    let r7 = pg::exec(c);
    check_status("insert", r7, pg::Status.Ok);
    check_int("insert: rows affected", pg::rows_affected(c), 1);
    check_int("insert: no rows", pg::rows(c), 0);

    // Notices.
    pg::sql(c, "NOTICE");
    let r8 = pg::simple(c);
    check_status("notice: query", r8, pg::Status.Ok);
    check_int("notice: count", pg::notice_count(c), 2);
    check_text("notice: last", pg::last_notice(c), "second notice");

    // Server errors leave the connection usable.
    pg::sql(c, "FAIL");
    let r9 = pg::exec(c);
    check_status("error: statement", r9, pg::Status.Server);
    check_text("error: sqlstate", pg::error_sqlstate(c), "42601");
    check_text("error: message", pg::error_message(c), "syntax error at or near \"FAIL\"");
    check("error: still connected", pg::connected(c));
    pg::sql(c, "UNIQUE");
    let r10 = pg::exec(c);
    check_status("error: unique violation", r10, pg::Status.Server);
    check_text("error: constraint", pg::error_constraint(c), "players_name_key");
    check_text("error: detail", pg::error_detail(c), "Key (name)=(ada) already exists.");
    pg::sql(c, "SELECT 1");
    let r11 = pg::exec(c);
    check_status("error: next query", r11, pg::Status.Ok);
    check_text("error: sqlstate cleared", pg::error_sqlstate(c), "");

    // Transactions.
    let r12 = pg::begin(c);
    check_status("transaction: begin", r12, pg::Status.Ok);
    check("transaction: status T", pg::transaction_status(c) == 'T');
    pg::sql(c, "FAIL");
    let r13 = pg::exec(c);
    check_status("transaction: failing statement", r13, pg::Status.Server);
    check("transaction: status E", pg::transaction_status(c) == 'E');
    pg::sql(c, "SELECT 1");
    let r14 = pg::exec(c);
    check_status("transaction: aborted block", r14, pg::Status.Server);
    check_text("transaction: aborted sqlstate", pg::error_sqlstate(c), "25P02");
    let r15 = pg::rollback(c);
    check_status("transaction: rollback", r15, pg::Status.Ok);
    check("transaction: idle again", pg::transaction_status(c) == 'I');
    let r16 = pg::begin(c);
    check_status("transaction: begin again", r16, pg::Status.Ok);
    pg::sql(c, "INSERT");
    let r17 = pg::exec(c);
    check_status("transaction: insert", r17, pg::Status.Ok);
    let r18 = pg::commit(c);
    check_status("transaction: commit", r18, pg::Status.Ok);
    check_text("transaction: commit tag", pg::command_tag(c), "COMMIT");
    check("transaction: committed", pg::transaction_status(c) == 'I');

    // Misuse.
    pg::sql(c, "SELECT 1");
    pg::bind_i64(c, 1);
    let r19 = pg::simple(c);
    check_status("misuse: simple query with parameters", r19, pg::Status.Misuse);
    pg::clear_params(c);
    check("long sql text is accepted", pg::sql(c, long_text[..]));
    check("sql with a zero byte is refused", !pg::sql(c, "a\x00b"));

    // Limits.
    pg::sql(c, "MANY");
    let r20 = pg::exec(c);
    check_status("limits: three hundred rows", r20, pg::Status.Ok);
    check_int("limits: all rows kept", pg::rows(c), 300);
    check_text("limits: last row", pg::text(c, 299, 0), "299");
    pg::sql(c, "CELLS");
    pg::result_limit(c, 16000);
    let r20b = pg::exec(c);
    check_status("limits: too many cells", r20b, pg::Status.TooLarge);
    check("limits: truncated", pg::truncated(c));
    check_int("limits: rows kept", pg::rows(c), 1000);
    pg::sql(c, "BIGROW");
    pg::result_limit(c, 65536);
    let r21 = pg::exec(c);
    check_status("limits: result bytes", r21, pg::Status.TooLarge);
    check_int("limits: two big rows fit", pg::rows(c), 2);
    pg::sql(c, "WIDE");
    let r22 = pg::exec(c);
    check_status("limits: too many columns", r22, pg::Status.TooLarge);
    check_int("limits: no columns kept", pg::columns(c), 0);
    pg::sql(c, "SELECT 1");
    let r23 = pg::exec(c);
    check_status("limits: still usable", r23, pg::Status.Ok);

    let r24 = pg::close(c);
    check_status("close", r24, pg::Status.Ok);
    check("closed", !pg::connected(c));
    // The slot can connect again.
    let r25 = pg::connect(c);
    check_status("reconnect", r25, pg::Status.Ok);
    pg::sql(c, "SELECT 1");
    let r26 = pg::exec(c);
    check_status("reconnect: query", r26, pg::Status.Ok);
    let r27 = pg::close(c);
    check_status("close again", r27, pg::Status.Ok);
    pg::free(c);
    return 1;
}

// ---- Timeouts and cancellation ----

coro fn timeouts() -> i64 yield aukio::Waits resume aukio::Event {
    let c = connect_to("alice", "secret");
    let r28 = pg::connect(c);
    check_status("timeout: connect", r28, pg::Status.Ok);
    pg::sql(c, "SLEEP");
    let started = aukio::now();
    let r29 = pg::simple_within(c, 80);
    check_status("timeout: stuck query", r29, pg::Status.TimedOut);
    let waited = (aukio::now() - started) / 1000000;
    check("timeout: waited the deadline", waited >= 80 && waited < 200);
    check("timeout: connection abandoned", !pg::connected(c));
    check_int("timeout: cancel request reached the server", fk_cancels, 1);
    check_int("timeout: cancel names the backend", fk_cancel_pid, FK_PID);
    check_int("timeout: cancel carries the key", fk_cancel_key, FK_KEY);
    pg::sql(c, "SELECT 1");
    let r30 = pg::exec(c);
    check_status("timeout: closed connection refuses queries", r30, pg::Status.Misuse);
    // The same slot connects again and works.
    let r31 = pg::connect(c);
    check_status("timeout: reconnect", r31, pg::Status.Ok);
    pg::sql(c, "SELECT 1");
    let r32 = pg::exec(c);
    check_status("timeout: query after reconnect", r32, pg::Status.Ok);
    // A plain aukio::timeout around pg::exec works too, with the application cancelling.
    pg::sql(c, "SLEEP");
    let t = aukio::timeout(50, pg::simple { c });
    check("timeout: aukio::timeout dropped the query", !t.finished);
    pg::cancel(c);
    pg::abandon(c);
    check_int("timeout: second cancel", fk_cancels, 2);
    check("timeout: abandoned", !pg::connected(c));
    pg::free(c);
    return 1;
}

// ---- Failures ----

coro fn failures_case() -> i64 yield aukio::Waits resume aukio::Event {
    // Nothing listens on this port.
    let lonely = pg::connection();
    pg::server(lonely, aukio::localhost_v4(5999));
    pg::login(lonely, "alice", "shop", "secret");
    let e1 = pg::connect(lonely);
    check_status("failure: refused", e1, pg::Status.Io);
    check("failure: refused reason", pg::io_error(lonely) == aukio::Err.Refused);
    pg::sql(lonely, "SELECT 1");
    let e2 = pg::exec(lonely);
    check_status("failure: query on a connection that never connected", e2, pg::Status.Misuse);
    pg::free(lonely);

    let c = connect_to("alice", "secret");
    pg::sql(c, "SELECT 1");
    let e3 = pg::exec(c);
    check_status("failure: query before connect", e3, pg::Status.Misuse);
    let e4 = pg::connect(c);
    check_status("failure: connect", e4, pg::Status.Ok);
    let e5 = pg::connect(c);
    check_status("failure: connect twice", e5, pg::Status.Misuse);
    pg::sql(c, "SELECT 1");
    let e6 = pg::exec_within(c, 500);
    check_status("failure: query with a deadline that is met", e6, pg::Status.Ok);
    check_text("failure: deadline result", pg::text(c, 0, 0), "1");
    pg::sql(c, "HANGUP");
    let e7 = pg::simple(c);
    check_status("failure: server hangs up mid-query", e7, pg::Status.Closed);
    check("failure: connection unusable afterwards", !pg::connected(c));
    pg::sql(c, "SELECT 1");
    let e8 = pg::exec(c);
    check_status("failure: query after hang-up", e8, pg::Status.Misuse);
    pg::free(c);
    return 1;
}

// ---- Faults ----

// Logs in and runs `rounds` queries, simple and extended with parameters, checking every answer. Returns how many
// finished correctly, or -1 when the login failed.
coro fn fault_run(rounds: i64) -> i64 yield aukio::Waits resume aukio::Event {
    let c = connect_to("alice", "secret");
    let st = pg::connect(c);
    if st != pg::Status.Ok { pg::free(c); return -1; }
    var good = 0;
    for i in rounds {
        var r = pg::Status.Ok;
        if i % 2 == 0 {
            pg::sql(c, "ROWS");
            r = pg::exec(c);
            if r == pg::Status.Ok && pg::rows(c) == 3 && pg::text(c, 1, 1) == "grace" { good++; }
        } else {
            pg::sql(c, "ECHO");
            pg::bind_i64(c, i);
            pg::bind_text(c, "fault");
            r = pg::exec(c);
            if r == pg::Status.Ok && pg::rows(c) == 1 {
                let n, ok = pg::get_i64(c, 0, 0);
                if ok && n == i { good++; }
            }
        }
        if r != pg::Status.Ok { break; }
    }
    pg::close(c);
    pg::free(c);
    return good;
}

// ---- Pool ----

var pool:           pg::Pool = pg::Pool {};
var served_by:      i64[8]   = [0; 8];
var wait_order:     i64      = 0;
var finished_users: i64      = 0;

coro fn pool_user(id: i64, hold_ms: i64) -> i64 yield aukio::Waits resume aukio::Event {
    let a = pg::acquire(pool);
    if a.status != pg::Status.Ok { return -1; }
    wait_order++;
    served_by[id] = wait_order;
    pg::sql(a.conn, "SELECT 1");
    let st = pg::exec(a.conn);
    aukio::sleep(hold_ms);
    pg::release(a.conn);
    finished_users++;
    if finished_users == 4 { pg::pool_close(pool); }
    return if st == pg::Status.Ok { 1 } else { 0 };
}

// A task of the queue tests: waits `delay_ms`, then takes a connection (giving up after `within_ms` when that is above 0),
// notes when it was served, and holds the connection for `hold_ms`.
var queue_order: i64[..8] = [];
var queue_at:    i64[8]   = [0; 8];
// How many `queue_user` tasks a scenario runs; the last to finish closes the pool so the fake server's sessions end.
var queue_expect: i64 = 0;
var queue_done:   i64 = 0;

coro fn queue_user(id: i64, delay_ms: i64, hold_ms: i64, within_ms: i64) -> i64 yield aukio::Waits resume aukio::Event {
    aukio::sleep(delay_ms);
    let a = pg::acquire_within(pool, within_ms);
    if a.status != pg::Status.Ok {
        queue_done++;
        if queue_done == queue_expect { pg::pool_close(pool); }
        return if a.status == pg::Status.TimedOut { -2 } else { -1 };
    }
    queue_order.push(id);
    queue_at[id] = aukio::now() / 1000000;
    aukio::sleep(hold_ms);
    pg::release(a.conn);
    queue_done++;
    if queue_done == queue_expect { pg::pool_close(pool); }
    return 1;
}

// Takes a connection under a plain `aukio::timeout`, which drops the acquire without letting it leave the queue.
coro fn queue_dropped(id: i64, delay_ms: i64, drop_ms: i64) -> i64 yield aukio::Waits resume aukio::Event {
    aukio::sleep(delay_ms);
    let t = aukio::timeout(drop_ms, pg::acquire { pool });
    if t.finished { return -1; }
    return 0;
}

// The pre-namespace names still work for one release; their calls print deprecation warnings.
coro fn old_names() -> i64 yield aukio::Waits resume aukio::Event {
    let c = connect_to("alice", "secret");
    let st_connect = pg_connect(c);
    check_status("deprecated names: connect", st_connect, pg::Status.Ok);
    pg::sql(c, "SELECT 1");
    let st_simple = pg_simple(c);
    check_status("deprecated names: simple", st_simple, pg::Status.Ok);
    check_text("deprecated names: text", pg::text(c, 0, 0), "1");
    pg::sql(c, "ECHO");
    pg::bind_i64(c, 3);
    pg::bind_text(c, "old");
    let st_exec = pg_exec(c);
    check_status("deprecated names: exec", st_exec, pg::Status.Ok);
    check_text("deprecated names: echoed text", pg::text(c, 0, 1), "old");
    pg_close(c);
    pg::free(c);
    return 1;
}

// ---- The tasks ----

root struct Tasks {
    server:   aukio::Cell<fk_server<Tasks>>[>..] = [],
    sessions: aukio::Cell<fk_session>[>..]       = [],
    logins:   aukio::Cell<login_as>[>..]         = [],
    queries:  aukio::Cell<queries>[>..]          = [],
    timeouts: aukio::Cell<timeouts>[>..]         = [],
    failures: aukio::Cell<failures_case>[>..]    = [],
    faulty:   aukio::Cell<fault_run>[>..]        = [],
    users:    aukio::Cell<pool_user>[>..]        = [],
    queued:   aukio::Cell<queue_user>[>..]       = [],
    dropped:  aukio::Cell<queue_dropped>[>..]    = [],
    olds:     aukio::Cell<old_names>[>..]        = [],
}
var tasks: Tasks = Tasks { .. };

fn start_server(connections: i64) {
    let l = aukio::tcp_listen(aukio::localhost_v4(PORT));
    assert(l.err == aukio::Err.Ok);
    aukio::spawn_detached(tasks, fk_server<Tasks> { tasks, l.listener, connections });
}

fn world(seed: i64) {
    aukio_testing::reset(tasks, seed);
    fk_auth = AUTH_TRUST;
    fk_password = "secret";
    fk_cancels = 0;
    fk_connections = 0;
    fk_terminated = 0;
}

fn login_case(label: const u8[:], auth: i64, user: const u8[:], password: const u8[:], want: i64) {
    world(1);
    fk_auth = auth;
    start_server(1);
    let h = aukio::spawn(tasks, login_as { user, password });
    aukio::run(tasks);
    check_int(label, aukio::take_result(tasks.logins, h), want);
}

fn main() {
    login_case("login trust", AUTH_TRUST, "alice", "secret", 1);
    login_case("login cleartext", AUTH_CLEAR, "alice", "secret", 1);
    login_case("login cleartext, wrong password", AUTH_CLEAR, "alice", "wrong", 2);
    login_case("login md5", AUTH_MD5_PW, "alice", "secret", 1);
    login_case("login md5, wrong password", AUTH_MD5_PW, "alice", "nope", 2);
    login_case("login scram", AUTH_SCRAM_PW, "alice", "secret", 1);
    login_case("login scram, wrong password", AUTH_SCRAM_PW, "alice", "wrong", 2);
    login_case("login scram, server proves nothing", AUTH_SCRAM_BAD_SIGNATURE, "alice", "secret", 3);
    login_case("login scram, hostile iteration count", AUTH_SCRAM_HUGE_ITERATIONS, "alice", "secret", 3);
    login_case("login scram, foreign nonce", AUTH_SCRAM_WRONG_NONCE, "alice", "secret", 3);
    login_case("login without a supported SASL mechanism", AUTH_NO_SASL, "alice", "secret", 3);
    login_case("login with an unsupported method", AUTH_UNSUPPORTED, "alice", "secret", 3);
    login_case("login with an oversized message", AUTH_OVERSIZED_MESSAGE, "alice", "secret", 5);
    login_case("login with garbage", AUTH_GARBAGE, "alice", "secret", 4);

    world(2);
    fk_auth = AUTH_SCRAM_PW;
    start_server(2);
    let q = aukio::spawn(tasks, queries {});
    aukio::run(tasks);
    check_int("queries finished", aukio::take_result(tasks.queries, q), 1);
    check_int("connections served", fk_connections, 2);
    check_int("goodbyes", fk_terminated, 2);

    world(2);
    fk_auth = AUTH_TRUST;
    start_server(1);
    let o = aukio::spawn(tasks, old_names {});
    aukio::run(tasks);
    check_int("deprecated names finished", aukio::take_result(tasks.olds, o), 1);

    world(3);
    fk_auth = AUTH_MD5_PW;
    start_server(4);
    let t = aukio::spawn(tasks, timeouts {});
    aukio::run(tasks);
    check_int("timeouts finished", aukio::take_result(tasks.timeouts, t), 1);

    world(5);
    fk_auth = AUTH_TRUST;
    start_server(1);
    let f = aukio::spawn(tasks, failures_case {});
    aukio::run(tasks);
    check_int("failures finished", aukio::take_result(tasks.failures, f), 1);

    // Spurious would-blocks, short reads and writes, and slow connects must change nothing a client can see.
    for seed in 6..16 {
        world(seed);
        aukio_testing::faults(seed, aukio_testing::Faults { again: 250, short_io: 400, connect_delay_ms: 5, .. });
        fk_auth = AUTH_SCRAM_PW;
        start_server(1);
        let r = aukio::spawn(tasks, fault_run { 12 });
        aukio::run(tasks);
        check_int("rough network, seed run", aukio::take_result(tasks.faulty, r), 12);
    }
    // Streams that fail: the client may finish or fail, with an error and never a crash or a hang.
    var survived = 0;
    for seed in 20..60 {
        world(seed);
        aukio_testing::faults(seed, aukio_testing::Faults { reset: 8, short_io: 300, .. });
        fk_auth = AUTH_SCRAM_PW;
        start_server(1);
        let r = aukio::spawn(tasks, fault_run { 12 });
        aukio::run(tasks);
        let got = aukio::take_result(tasks.faulty, r);
        check("failing streams: a clean outcome", got >= -1 && got <= 12);
        if got == 12 { survived++; }
    }
    check("failing streams: some runs survive and some do not", survived > 0 && survived < 40);

    world(4);
    fk_auth = AUTH_TRUST;
    start_server(2);
    pool = pg::pool(2, aukio::localhost_v4(PORT), "alice", "shop", "secret");
    finished_users = 0;
    wait_order = 0;
    check("pool is valid", pg::pool_valid(pool));
    let u0 = aukio::spawn(tasks, pool_user { 0, 30 });
    let u1 = aukio::spawn(tasks, pool_user { 1, 30 });
    let u2 = aukio::spawn(tasks, pool_user { 2, 10 });
    let u3 = aukio::spawn(tasks, pool_user { 3, 10 });
    aukio::run(tasks);
    check_int("pool user 0", aukio::take_result(tasks.users, u0), 1);
    check_int("pool user 1", aukio::take_result(tasks.users, u1), 1);
    check_int("pool user 2", aukio::take_result(tasks.users, u2), 1);
    check_int("pool user 3", aukio::take_result(tasks.users, u3), 1);
    check_int("pool made two connections", fk_connections, 2);
    check("pool: waiters came after the first two", served_by[2] > 2 && served_by[3] > 2);
    pg::pool_discard(pool);

    // The pool is fair: with one connection held, the waiters get it in the order they asked.
    world(5);
    start_server(1);
    pool = pg::pool(1, aukio::localhost_v4(PORT), "alice", "shop", "secret");
    queue_order.clear();
    queue_expect = 5;
    queue_done = 0;
    let q0 = aukio::spawn(tasks, queue_user { 0, 0, 20, 0 });
    let q1 = aukio::spawn(tasks, queue_user { 1, 4, 1, 0 });
    let q2 = aukio::spawn(tasks, queue_user { 2, 1, 1, 0 });
    let q3 = aukio::spawn(tasks, queue_user { 3, 3, 1, 0 });
    let q4 = aukio::spawn(tasks, queue_user { 4, 2, 1, 0 });
    aukio::run(tasks);
    check_int("queue: first", aukio::take_result(tasks.queued, q0), 1);
    check_int("queue: second", aukio::take_result(tasks.queued, q1), 1);
    check_int("queue: third", aukio::take_result(tasks.queued, q2), 1);
    check_int("queue: fourth", aukio::take_result(tasks.queued, q3), 1);
    check_int("queue: fifth", aukio::take_result(tasks.queued, q4), 1);
    check_int("queue: served all five", queue_order.len, 5);
    check("queue: served in the order they asked", queue_order[0] == 0 && queue_order[1] == 2 && queue_order[2] == 4 && queue_order[3] == 3 && queue_order[4] == 1);
    pg::pool_discard(pool);

    // A waiter that gives up with `pg::acquire_within` leaves the line at once, and the next one is served when the connection
    // comes back.
    world(6);
    start_server(1);
    pool = pg::pool(1, aukio::localhost_v4(PORT), "alice", "shop", "secret");
    queue_order.clear();
    queue_expect = 3;
    queue_done = 0;
    let w0 = aukio::spawn(tasks, queue_user { 0, 0, 30, 0 });
    let w1 = aukio::spawn(tasks, queue_user { 1, 2, 1, 5 });
    let w2 = aukio::spawn(tasks, queue_user { 2, 3, 1, 0 });
    aukio::run(tasks);
    check_int("within: holder", aukio::take_result(tasks.queued, w0), 1);
    check_int("within: gave up", aukio::take_result(tasks.queued, w1), -2);
    check_int("within: next in line", aukio::take_result(tasks.queued, w2), 1);
    check_int("within: only two were served", queue_order.len, 2);
    check("within: the next one got it when the holder gave it back", queue_at[2] >= 30 && queue_at[2] < 40);
    pg::pool_discard(pool);

    // A waiter dropped by a plain `aukio::timeout` cannot say it left; the line skips it once it has stopped looking, so the
    // tasks behind it are served late but are served.
    world(7);
    start_server(1);
    pool = pg::pool(1, aukio::localhost_v4(PORT), "alice", "shop", "secret");
    queue_order.clear();
    queue_expect = 3;
    queue_done = 0;
    let d0 = aukio::spawn(tasks, queue_user { 0, 0, 10, 0 });
    let d1 = aukio::spawn(tasks, queue_dropped { 1, 1, 4 });
    let d2 = aukio::spawn(tasks, queue_user { 2, 2, 1, 0 });
    let d3 = aukio::spawn(tasks, queue_user { 3, 3, 1, 0 });
    aukio::run(tasks);
    check_int("dropped: holder", aukio::take_result(tasks.queued, d0), 1);
    check_int("dropped: the dropped acquire", aukio::take_result(tasks.dropped, d1), 0);
    check_int("dropped: second", aukio::take_result(tasks.queued, d2), 1);
    check_int("dropped: third", aukio::take_result(tasks.queued, d3), 1);
    check("dropped: the others were served in order", queue_order.len == 3 && queue_order[1] == 2 && queue_order[2] == 3);
    check("dropped: after the stale time, not much later", queue_at[2] < 10 + pg::TICKET_STALE_MS + 10);
    pg::pool_discard(pool);
    finish();
}
