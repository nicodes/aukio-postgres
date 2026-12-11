// The client against a real PostgreSQL over real TCP, on every login method the client supports. The server comes from
// the environment (PGHOST, PGPORT) and is the disposable one that tools/run_tests.py starts, with the roles of
// postgres/setup.sh. Requires Linux or macOS, where Aukio has real sockets.
import aukio from "github.com/nicodes/aukio@v0.5.0";
import aukio_postgres from "../..";
import platform.aukio;
import support from "../support";
import os;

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

fn server_addr() -> aukio::Addr {
    var host: u8[>..] = [];
    var port: u8[>..] = [];
    let ok = env("PGHOST", host) && env("PGPORT", port);
    if !ok { print("PGHOST and PGPORT must name the test server"); assert(false); }
    var text: u8[>..] = [];
    text.append(host[..]);
    text.push(':');
    text.append(port[..]);
    let a = aukio::parse_addr(text[..]);
    if a.err != aukio::Err.Ok { print("cannot read the server address ", text[..]); assert(false); }
    return a.addr;
}

fn connect_as(user: const u8[:], database: const u8[:], password: const u8[:]) -> pg::Conn {
    let c = pg::connection();
    pg::server(c, server_addr());
    pg::login(c, user, database, password);
    pg::application(c, "aukio-postgres-test");
    return c;
}

coro fn login_check(user: const u8[:], password: const u8[:], want: pg::Status, sqlstate: const u8[:]) -> i64 yield aukio::Waits resume aukio::Event {
    let c = connect_as(user, "shop", password);
    let st = pg::connect(c);
    check_status("login", st, want);
    if want == pg::Status.Ok {
        check_text("login: version looks like a PostgreSQL", pg::server_version(c)[..2], "17");
        pg::sql(c, "SELECT current_user::text, current_database()::text");
        let q = pg::exec(c);
        check_status("login: query", q, pg::Status.Ok);
        check_text("login: user", pg::text(c, 0, 0), user);
        check_text("login: database", pg::text(c, 0, 1), "shop");
        pg::close(c);
    } else {
        check_text("login: sqlstate", pg::error_sqlstate(c), sqlstate);
    }
    pg::free(c);
    return 1;
}

var blob: u8[>..] = [];

// Everything on one connection as the leaderboard's owner: schema, typed round trips, errors, transactions, notices.
coro fn session() -> i64 yield aukio::Waits resume aukio::Event {
    let c = connect_as("scram_user", "shop", "scram-secret");
    let st = pg::connect(c);
    check_status("session: connect", st, pg::Status.Ok);
    if st != pg::Status.Ok { pg::free(c); return 0; }

    // A migration script through the simple protocol.
    pg::sql(c, """
        DROP TABLE IF EXISTS runs;
        DROP TABLE IF EXISTS players;
        CREATE TABLE players (id bigserial PRIMARY KEY, name text NOT NULL UNIQUE, key_hash bytea NOT NULL);
        CREATE TABLE runs (id bigserial PRIMARY KEY, player_id bigint NOT NULL REFERENCES players(id), game text NOT NULL,
            score bigint NOT NULL, ratio double precision, ok boolean NOT NULL DEFAULT true, created timestamptz NOT NULL DEFAULT now());
        CREATE INDEX runs_board ON runs (game, score DESC);
        """);
    let m = pg::simple(c);
    check_status("session: migration script", m, pg::Status.Ok);
    check_text("session: last tag", pg::command_tag(c), "CREATE INDEX");

    // Typed parameters and results.
    pg::sql(c, "INSERT INTO players (name, key_hash) VALUES ($1, $2) RETURNING id, name, encode(key_hash, 'hex')");
    pg::bind_text(c, "ada \"the\" 'first' \\ ünïcödé");
    pg::bind_bytes(c, "\x00\x01\xfe\xff");
    let i1 = pg::exec(c);
    check_status("session: insert player", i1, pg::Status.Ok);
    check_int("session: one row returned", pg::rows(c), 1);
    check_text("session: name round trip", pg::text(c, 0, 1), "ada \"the\" 'first' \\ ünïcödé");
    check_text("session: bytes as hex", pg::text(c, 0, 2), "0001feff");
    let id, idok = pg::get_i64(c, 0, 0);
    check("session: bigserial", idok && id >= 1);
    check_text("session: tag", pg::command_tag(c), "INSERT 0 1");

    pg::sql(c, "SELECT $1::bigint, $2::bigint, $3::int, $4::float8, $5::bool, $6::text, $7::bytea, $8::numeric, $9::float8, NULL::text");
    pg::bind_i64(c, -9223372036854775807 - 1);
    pg::bind_i64(c, 9223372036854775807);
    pg::bind_i32(c, -2147483647 - 1);
    pg::bind_f64(c, 0.1);
    pg::bind_bool(c, true);
    pg::bind_null(c);
    pg::bind_bytes(c, "\x00abc");
    pg::bind_typed(c, pg::OID_NUMERIC, "12345678901234567890.123456789");
    pg::bind_f64(c, 1.0 / 0.0);
    let i2 = pg::exec(c);
    check_status("session: typed parameters", i2, pg::Status.Ok);
    let a, aok = pg::get_i64(c, 0, 0);
    check("session: int8 min", aok && a == -9223372036854775807 - 1);
    let b, bok = pg::get_i64(c, 0, 1);
    check("session: int8 max", bok && b == 9223372036854775807);
    let d, dok = pg::get_i64(c, 0, 2);
    check("session: int4 min", dok && d == -2147483647 - 1);
    let e, eok = pg::get_f64(c, 0, 3);
    check("session: float8 round trip", eok && e == 0.1);
    let f, fok = pg::get_bool(c, 0, 4);
    check("session: bool", fok && f);
    check("session: null text", pg::is_null(c, 0, 5));
    blob.clear();
    check("session: bytea", pg::get_bytes(c, 0, 6, blob));
    check_hex("session: bytea value", blob[..], "00616263");
    check_text("session: numeric as text", pg::text(c, 0, 7), "12345678901234567890.123456789");
    let g, gok = pg::get_f64(c, 0, 8);
    check("session: infinity", gok && g > 1.0e308);
    check("session: null column", pg::is_null(c, 0, 9));
    check_int("session: column types", pg::column_type(c, 0), pg::OID_INT8);
    check_int("session: text column type", pg::column_type(c, 5), pg::OID_TEXT);

    // Errors.
    pg::sql(c, "INSERT INTO players (name, key_hash) VALUES ($1, $2)");
    pg::bind_text(c, "ada \"the\" 'first' \\ ünïcödé");
    pg::bind_bytes(c, "x");
    let u = pg::exec(c);
    check_status("session: unique violation", u, pg::Status.Server);
    check_text("session: unique sqlstate", pg::error_sqlstate(c), "23505");
    check_text("session: unique constraint", pg::error_constraint(c), "players_name_key");
    check("session: unique detail", pg::error_detail(c).len > 0);
    pg::sql(c, "SELEC 1");
    let s = pg::simple(c);
    check_status("session: syntax error", s, pg::Status.Server);
    check_text("session: syntax sqlstate", pg::error_sqlstate(c), "42601");
    pg::sql(c, "SELECT * FROM nothing_here");
    let n = pg::exec(c);
    check_status("session: missing table", n, pg::Status.Server);
    check_text("session: missing table sqlstate", pg::error_sqlstate(c), "42P01");
    pg::sql(c, "SELECT 1 / $1::int");
    pg::bind_i32(c, 0);
    let z = pg::exec(c);
    check_status("session: division by zero", z, pg::Status.Server);
    check_text("session: division sqlstate", pg::error_sqlstate(c), "22012");
    pg::sql(c, "SELECT 1");
    let again = pg::exec(c);
    check_status("session: usable after errors", again, pg::Status.Ok);

    // Transactions: a rolled-back insert is gone, a committed one stays, an error poisons the block.
    let t1 = pg::begin(c);
    check_status("transaction: begin", t1, pg::Status.Ok);
    check("transaction: status", pg::transaction_status(c) == 'T');
    pg::sql(c, "INSERT INTO players (name, key_hash) VALUES ('rolled back', 'x')");
    let t2 = pg::simple(c);
    check_status("transaction: insert", t2, pg::Status.Ok);
    let t3 = pg::rollback(c);
    check_status("transaction: rollback", t3, pg::Status.Ok);
    pg::sql(c, "SELECT count(*) FROM players WHERE name = 'rolled back'");
    let t4 = pg::exec(c);
    check_status("transaction: count", t4, pg::Status.Ok);
    check_text("transaction: rolled back row is gone", pg::text(c, 0, 0), "0");
    let t5 = pg::begin(c);
    check_status("transaction: begin again", t5, pg::Status.Ok);
    pg::sql(c, "INSERT INTO players (name, key_hash) VALUES ('committed', 'x')");
    let t6 = pg::simple(c);
    check_status("transaction: insert again", t6, pg::Status.Ok);
    pg::sql(c, "SELEC 1");
    let t7 = pg::simple(c);
    check_status("transaction: failing statement", t7, pg::Status.Server);
    check("transaction: failed state", pg::transaction_status(c) == 'E');
    pg::sql(c, "SELECT 1");
    let t8 = pg::exec(c);
    check_status("transaction: aborted block", t8, pg::Status.Server);
    check_text("transaction: aborted sqlstate", pg::error_sqlstate(c), "25P02");
    let t9 = pg::commit(c);
    check_status("transaction: commit of a failed block", t9, pg::Status.Ok);
    check_text("transaction: server rolled it back", pg::command_tag(c), "ROLLBACK");
    pg::sql(c, "SELECT count(*) FROM players WHERE name = 'committed'");
    let t10 = pg::exec(c);
    check_text("transaction: nothing committed", pg::text(c, 0, 0), "0");
    let t11 = pg::begin(c);
    pg::sql(c, "INSERT INTO players (name, key_hash) VALUES ('committed', 'x')");
    let t12 = pg::simple(c);
    let t13 = pg::commit(c);
    check_status("transaction: commit", t13, pg::Status.Ok);
    pg::sql(c, "SELECT count(*) FROM players WHERE name = 'committed'");
    let t14 = pg::exec(c);
    check_text("transaction: committed row stays", pg::text(c, 0, 0), "1");

    // Notices.
    pg::sql(c, "DO $$ BEGIN RAISE NOTICE 'hello from the server'; END $$");
    let nn = pg::simple(c);
    check_status("notice: statement", nn, pg::Status.Ok);
    check_int("notice: count", pg::notice_count(c), 1);
    check_text("notice: message", pg::last_notice(c), "hello from the server");

    // A leaderboard: rows, a top-N and the rank around a player.
    pg::sql(c, """
        INSERT INTO players (name, key_hash) SELECT 'p' || g, 'x' FROM generate_series(1, 30) g;
        INSERT INTO runs (player_id, game, score, ratio)
            SELECT p.id, 'snake', (p.id * 37) % 101, (p.id % 7) / 7.0 FROM players p WHERE p.name LIKE 'p%';
        """);
    let l0 = pg::simple(c);
    check_status("board: fill", l0, pg::Status.Ok);
    pg::sql(c, """
        SELECT pl.name, r.score, rank() OVER (ORDER BY r.score DESC, r.id) AS place
        FROM runs r JOIN players pl ON pl.id = r.player_id WHERE r.game = $1 ORDER BY place LIMIT $2
        """);
    pg::bind_text(c, "snake");
    pg::bind_i64(c, 5);
    let l1 = pg::exec(c);
    check_status("board: top five", l1, pg::Status.Ok);
    check_int("board: rows", pg::rows(c), 5);
    check_text("board: columns", pg::column_name(c, 2), "place");
    var previous = 1000;
    var sorted = true;
    for r in 5 { let sc, ok = pg::get_i64(c, r, 1); if sc > previous { sorted = false; } previous = sc; }
    check("board: sorted by score", sorted);
    pg::sql(c, """
        WITH ranked AS (SELECT pl.name, r.score, rank() OVER (ORDER BY r.score DESC, r.id) AS place
                        FROM runs r JOIN players pl ON pl.id = r.player_id WHERE r.game = $1)
        SELECT name, score, place FROM ranked WHERE place BETWEEN
            (SELECT place FROM ranked WHERE name = $2) - $3 AND (SELECT place FROM ranked WHERE name = $2) + $3 ORDER BY place
        """);
    pg::bind_text(c, "snake");
    pg::bind_text(c, "p15");
    pg::bind_i64(c, 2);
    let l2 = pg::exec(c);
    check_status("board: around a player", l2, pg::Status.Ok);
    check_int("board: five neighbours", pg::rows(c), 5);

    // A cursor: a result fetched in batches.
    pg::fetch_size(c, 1000);
    pg::sql(c, "SELECT g, md5(g::text) FROM generate_series(1, 2500) g");
    let b1 = pg::exec(c);
    check_status("cursor: first batch", b1, pg::Status.Ok);
    check_int("cursor: first batch rows", pg::rows(c), 1000);
    check("cursor: more rows wait", pg::has_more(c));
    check("cursor: still connected", pg::connected(c));
    check_text("cursor: first value", pg::text(c, 0, 0), "1");
    check_text("cursor: column name", pg::column_name(c, 1), "md5");
    pg::sql(c, "SELECT 1");
    let busy = pg::exec(c);
    check_status("cursor: another statement is refused", busy, pg::Status.Misuse);
    let b2 = pg::fetch(c);
    check_status("cursor: second batch", b2, pg::Status.Ok);
    check_int("cursor: second batch rows", pg::rows(c), 1000);
    check_text("cursor: second batch first value", pg::text(c, 0, 0), "1001");
    check_text("cursor: its column", pg::column_name(c, 0), "g");
    check("cursor: more rows wait again", pg::has_more(c));
    let b3 = pg::fetch(c);
    check_status("cursor: last batch", b3, pg::Status.Ok);
    check_int("cursor: last batch rows", pg::rows(c), 500);
    check_text("cursor: last value", pg::text(c, 499, 0), "2500");
    check("cursor: nothing more", !pg::has_more(c));
    check_text("cursor: tag of the last batch", pg::command_tag(c), "SELECT 500");
    let b4 = pg::fetch(c);
    check_status("cursor: fetch after the end", b4, pg::Status.Misuse);
    pg::sql(c, "SELECT g FROM generate_series(1, 5000) g");
    let e1 = pg::exec(c);
    check_status("cursor: reopened", e1, pg::Status.Ok);
    check("cursor: open again", pg::has_more(c));
    let e2 = pg::fetch_close(c);
    check_status("cursor: closed early", e2, pg::Status.Ok);
    check("cursor: closed", !pg::has_more(c));
    pg::sql(c, "SELECT 1 / (g - 1500) FROM generate_series(1, 3000) g");
    let f1 = pg::exec(c);
    check_status("cursor: first batch before the error", f1, pg::Status.Ok);
    let f2 = pg::fetch(c);
    check_status("cursor: the error arrives with the batch", f2, pg::Status.Server);
    check_text("cursor: sqlstate", pg::error_sqlstate(c), "22012");
    check("cursor: no cursor after an error", !pg::has_more(c));
    pg::fetch_size(c, 0);
    pg::sql(c, "SELECT 7");
    let after = pg::exec(c);
    check_status("cursor: usable after an error", after, pg::Status.Ok);
    check_text("cursor: answer", pg::text(c, 0, 0), "7");

    // Limits against a real server.
    pg::sql(c, "SELECT g, md5(g::text), g * 2 FROM generate_series(1, 1000) g");
    let big = pg::exec(c);
    check_status("limits: a thousand rows", big, pg::Status.Ok);
    check_int("limits: rows", pg::rows(c), 1000);
    check_text("limits: last value", pg::text(c, 999, 0), "1000");
    pg::sql(c, "SELECT g, md5(g::text), g * 2 FROM generate_series(1, 20000) g");
    let wide = pg::exec(c);
    check_status("limits: twenty thousand rows", wide, pg::Status.Ok);
    check_int("limits: all rows kept", pg::rows(c), 20000);
    check_text("limits: last row", pg::text(c, 19999, 0), "20000");
    pg::result_limit(c, 100000);
    let toobig = pg::exec(c);
    check_status("limits: result over the limit", toobig, pg::Status.TooLarge);
    check("limits: truncated", pg::truncated(c));
    check("limits: still connected", pg::connected(c));
    pg::result_limit(c, 0);
    pg::sql(c, "SELECT repeat('x', 40000)");
    let long = pg::exec(c);
    check_status("limits: a message bigger than the first buffer", long, pg::Status.Ok);
    check_int("limits: its length", pg::text(c, 0, 0).len, 40000);
    pg::sql(c, "SELECT repeat('x', 70000000)");
    let huge = pg::exec(c);
    check_status("limits: a message bigger than the receive limit", huge, pg::Status.TooLarge);
    check("limits: connection closed", !pg::connected(c));
    let r2 = pg::connect(c);
    check_status("limits: reconnect", r2, pg::Status.Ok);

    // Timeout and cancellation.
    pg::sql(c, "SELECT pg_sleep(30)");
    let w = pg::exec_within(c, 300);
    check_status("timeout: stuck query", w, pg::Status.TimedOut);
    let probe = connect_as("scram_user", "shop", "scram-secret");
    let pc = pg::connect(probe);
    check_status("timeout: probe connect", pc, pg::Status.Ok);
    var gone = false;
    for _ in 50 {
        pg::sql(probe, "SELECT count(*) FROM pg_stat_activity WHERE query LIKE 'SELECT pg_sleep(30)' AND pid <> pg_backend_pid() AND state = 'active'");
        let pq = pg::exec(probe);
        if pg::text(probe, 0, 0) == "0" { gone = true; break; }
        aukio::sleep(100);
    }
    check("timeout: the server stopped the query", gone);
    pg::close(probe);
    pg::free(probe);
    let r3 = pg::connect(c);
    check_status("timeout: reconnect", r3, pg::Status.Ok);
    pg::sql(c, "SELECT 1");
    let after = pg::exec(c);
    check_status("timeout: usable again", after, pg::Status.Ok);
    pg::sql(c, "DROP TABLE runs; DROP TABLE players");
    pg::simple(c);
    pg::close(c);
    pg::free(c);
    return 1;
}

// ---- A pool under concurrent use ----

var pool:       pg::Pool = pg::Pool {};
var finished:   i64      = 0;
var total_rows: i64      = 0;

coro fn worker(id: i64, rounds: i64) -> i64 yield aukio::Waits resume aukio::Event {
    var good = 0;
    for r in rounds {
        let a = pg::acquire(pool);
        if a.status != pg::Status.Ok { return -1; }
        pg::sql(a.conn, "INSERT INTO pooled (worker, round) VALUES ($1, $2)");
        pg::bind_i64(a.conn, id);
        pg::bind_i64(a.conn, r);
        let i = pg::exec(a.conn);
        pg::sql(a.conn, "SELECT count(*) FROM pooled WHERE worker = $1");
        pg::bind_i64(a.conn, id);
        let q = pg::exec(a.conn);
        let n, ok = pg::get_i64(a.conn, 0, 0);
        if i == pg::Status.Ok && q == pg::Status.Ok && ok && n == r + 1 { good++; }
        pg::release(a.conn);
    }
    finished++;
    if finished == 6 { pg::pool_close(pool); }
    return good;
}

coro fn pool_setup() -> i64 yield aukio::Waits resume aukio::Event {
    let c = connect_as("scram_user", "shop", "scram-secret");
    let st = pg::connect(c);
    if st != pg::Status.Ok { return 0; }
    pg::sql(c, "DROP TABLE IF EXISTS pooled; CREATE TABLE pooled (worker bigint, round bigint)");
    let r = pg::simple(c);
    pg::close(c);
    pg::free(c);
    return if r == pg::Status.Ok { 1 } else { 0 };
}

coro fn pool_check() -> i64 yield aukio::Waits resume aukio::Event {
    let c = connect_as("scram_user", "shop", "scram-secret");
    let st = pg::connect(c);
    if st != pg::Status.Ok { return 0; }
    pg::sql(c, "SELECT count(*), count(DISTINCT worker) FROM pooled");
    let r = pg::exec(c);
    check_text("pool: rows written", pg::text(c, 0, 0), "60");
    check_text("pool: workers", pg::text(c, 0, 1), "6");
    pg::sql(c, "SELECT count(*) FROM pg_stat_activity WHERE application_name = 'aukio-postgres-pool' AND pid <> pg_backend_pid()");
    let r2 = pg::exec(c);
    pg::sql(c, "DROP TABLE pooled");
    pg::simple(c);
    pg::close(c);
    pg::free(c);
    return 1;
}

root struct Tasks {
    logins:  aukio::Cell<login_check>[>..] = [],
    session: aukio::Cell<session>[>..]     = [],
    setup:   aukio::Cell<pool_setup>[>..]  = [],
    workers: aukio::Cell<worker>[>..]      = [],
    verify:  aukio::Cell<pool_check>[>..]  = [],
}
var tasks: Tasks = Tasks { .. };

fn login_case(user: const u8[:], password: const u8[:], want: pg::Status, sqlstate: const u8[:]) {
    let h = aukio::spawn(tasks, login_check { user, password, want, sqlstate });
    aukio::run(tasks);
    aukio::take_result(tasks.logins, h);
}

fn main() {
    print("== logins");
    login_case("scram_user", "scram-secret", pg::Status.Ok, "");
    login_case("md5_user", "md5-secret", pg::Status.Ok, "");
    login_case("clear_user", "clear-secret", pg::Status.Ok, "");
    login_case("scram_user", "wrong", pg::Status.Server, "28P01");
    login_case("md5_user", "wrong", pg::Status.Server, "28P01");
    login_case("clear_user", "wrong", pg::Status.Server, "28P01");
    login_case("nobody", "x", pg::Status.Server, "28P01");

    print("== session");
    let s = aukio::spawn(tasks, session {});
    aukio::run(tasks);
    check_int("session finished", aukio::take_result(tasks.session, s), 1);

    print("== pool");
    let p = aukio::spawn(tasks, pool_setup {});
    aukio::run(tasks);
    check_int("pool setup", aukio::take_result(tasks.setup, p), 1);
    pool = pg::pool(3, server_addr(), "scram_user", "shop", "scram-secret");
    pg::pool_application(pool, "aukio-postgres-pool");
    var handles: aukio::Handle<worker>[..6] = [];
    for i in 6 { handles.push(aukio::spawn(tasks, worker { i, 10 })); }
    aukio::run(tasks);
    for i in 6 { check_int("pool worker", aukio::take_result(tasks.workers, handles[i]), 10); }
    pg::pool_discard(pool);
    let v = aukio::spawn(tasks, pool_check {});
    aukio::run(tasks);
    check_int("pool verified", aukio::take_result(tasks.verify, v), 1);
    finish();
}
