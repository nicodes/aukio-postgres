// Benchmarks against a running PostgreSQL (PGHOST, PGPORT; the roles of tests/integration/postgres/setup.sh):
//     goose build bench/main.goose -o pg-bench && taskset -c 7 ./pg-bench connect|connect_cold|simple|exec|decode|pool|poolwait|encode|memory|memory_freed
// Every line printed is "name value unit". The tokio-postgres twin lives in the private notes (nicodes/aukio-postgres/bench-reference), because this repository holds no Rust source.
import aukio from "github.com/nicodes/aukio@v0.5.0";
import aukio_postgres from "..";
import platform.aukio;
import os;

fn server_addr() -> aukio::Addr {
    var host: u8[>..] = [];
    var port: u8[>..] = [];
    let ok = env("PGHOST", host) && env("PGPORT", port);
    if !ok { print("PGHOST and PGPORT must name the server"); assert(false); }
    var text: u8[>..] = [];
    text.append(host[..]);
    text.push(':');
    text.append(port[..]);
    let a = aukio::parse_addr(text[..]);
    assert(a.err == aukio::Err.Ok);
    return a.addr;
}

fn connection() -> pg::Conn {
    let c = pg::connection();
    pg::server(c, server_addr());
    var user: u8[>..] = [];
    var pw:   u8[>..] = [];
    if env("PGUSER", user) && env("PGPASSWORD", pw) { pg::login(c, user[..], "shop", pw[..]); } else { pg::login(c, "scram_user", "shop", "scram-secret"); }
    return c;
}

fn report(name: const u8[:], v: f64, unit: const u8[:]) { print(name, " ", v, " ", unit); }

fn rss_kb() -> i64 {
    // Resident set size from /proc/self/statm (pages of 4 KiB).
    var text: u8[>..] = [];
    if !read_file("/proc/self/statm", text) { return 0; }
    var i = 0;
    while i < text.len && text[i] != ' ' { i++; }
    i++;
    var n = 0;
    while i < text.len && text[i] >= '0' && text[i] <= '9' { n = n * 10 + (text[i] - '0'); i++; }
    return n * 4;
}

// The read and write system calls the process has made so far (`syscr` and `syscw` of /proc/self/io).
fn io_calls(key: const u8[:]) -> i64 {
    var text: u8[>..] = [];
    if !read_file("/proc/self/io", text) { return 0; }
    var i = 0;
    while i + key.len < text.len {
        if text[i..i + key.len] == key && (i == 0 || text[i - 1] == '\n') {
            var n = 0;
            var k = i + key.len;
            while k < text.len && text[k] == ' ' { k++; }
            while k < text.len && text[k] >= '0' && text[k] <= '9' { n = n * 10 + (text[k] - '0'); k++; }
            return n;
        }
        i++;
    }
    return 0;
}

coro fn connect_bench(rounds: i64) -> i64 yield aukio::Waits resume aukio::Event {
    let c = connection();
    var total = 0;
    for _ in rounds {
        let t0 = clock_ns();
        let st = pg::connect(c);
        total += clock_ns() - t0;
        assert(st == pg::Status.Ok);
        pg::close(c);
    }
    report("connect_scram_ms", total / 1000000.0 / rounds, "ms");
    pg::free(c);
    return 1;
}

coro fn simple_bench(rounds: i64) -> i64 yield aukio::Waits resume aukio::Event {
    let c = connection();
    let st1 = pg::connect(c); assert(st1 == pg::Status.Ok);
    pg::sql(c, "SELECT 1");
    for _ in 2000 { pg::simple(c); }
    let r0 = io_calls("syscr:");
    let w0 = io_calls("syscw:");
    let t0 = clock_ns();
    for _ in rounds { let st2 = pg::simple(c); assert(st2 == pg::Status.Ok); }
    let ns = clock_ns() - t0;
    report("simple_reads_per_query", (io_calls("syscr:") - r0) * 1.0 / rounds, "calls");
    report("simple_writes_per_query", (io_calls("syscw:") - w0) * 1.0 / rounds, "calls");
    report("simple_select1_us", ns / 1000.0 / rounds, "us/query");
    report("simple_select1_qps", rounds * 1.0e9 / ns, "q/s");
    pg::close(c);
    pg::free(c);
    return 1;
}

coro fn exec_bench(rounds: i64) -> i64 yield aukio::Waits resume aukio::Event {
    let c = connection();
    let st3 = pg::connect(c); assert(st3 == pg::Status.Ok);
    pg::sql(c, "SELECT $1::int8, $2::text");
    for _ in 2000 { pg::bind_i64(c, 7); pg::bind_text(c, "hello"); pg::exec(c); }
    let t0 = clock_ns();
    for i in rounds {
        pg::bind_i64(c, i);
        pg::bind_text(c, "hello");
        let st4 = pg::exec(c); assert(st4 == pg::Status.Ok);
    }
    let ns = clock_ns() - t0;
    report("exec_params_us", ns / 1000.0 / rounds, "us/query");
    report("exec_params_qps", rounds * 1.0e9 / ns, "q/s");
    pg::sql(c, "SELECT $1::int8, $2::text");
    for _ in 2000 { pg::bind_i64(c, 7); pg::bind_text(c, "hello"); pg::exec_prepared(c); }
    let t1 = clock_ns();
    for i in rounds {
        pg::bind_i64(c, i);
        pg::bind_text(c, "hello");
        let stp = pg::exec_prepared(c);
        assert(stp == pg::Status.Ok);
    }
    let ns1 = clock_ns() - t1;
    report("exec_prepared_us", ns1 / 1000.0 / rounds, "us/query");
    report("exec_prepared_qps", rounds * 1.0e9 / ns1, "q/s");
    pg::close(c);
    pg::free(c);
    return 1;
}

coro fn decode_bench(rounds: i64) -> i64 yield aukio::Waits resume aukio::Event {
    let c = connection();
    let st5 = pg::connect(c); assert(st5 == pg::Status.Ok);
    // 1000 rows of 4 columns (4000 cells, under the 4096-cell limit): integer, bigint text, text, float.
    pg::sql(c, "SELECT g::int8, (g * 7919)::text, 'row number ' || g, g::float8 / 3 FROM generate_series(1, 1000) g");
    for _ in 20 { pg::exec(c); }
    var payload = 0;
    for r in 1000 { for k in 4 { payload += pg::text(c, r, k).len; } }
    var bytes = 0;
    var sum = 0;
    let t0 = clock_ns();
    for _ in rounds {
        let st6 = pg::exec(c); assert(st6 == pg::Status.Ok);
        assert(pg::rows(c) == 1000);
        bytes += payload;
    }
    let ns = clock_ns() - t0;
    report("decode_rows_per_s", rounds * 1000.0 * 1.0e9 / ns, "rows/s");
    report("decode_mb_per_s", bytes * 1000.0 / ns, "MB/s");
    report("decode_query_ms", ns / 1.0e6 / rounds, "ms/query");
    // The same query through the simple protocol (text results), as the reference's simple_query does.
    pg::sql(c, "SELECT g::int8, (g * 7919)::text, 'row number ' || g, g::float8 / 3 FROM generate_series(1, 1000) g");
    let ts = clock_ns();
    for _ in rounds { let sts = pg::simple(c); assert(sts == pg::Status.Ok); }
    report("decode_simple_rows_per_s", rounds * 1000.0 * 1.0e9 / (clock_ns() - ts), "rows/s");
    // Reading every cell as the application would.
    let t1 = clock_ns();
    for _ in rounds {
        pg::exec(c);
        for r in 1000 {
            let a, ok = pg::get_i64(c, r, 0);
            sum += a;
            sum += pg::text(c, r, 2).len;
            let f, ok2 = pg::get_f64(c, r, 3);
            sum += f as i64;
        }
    }
    let ns2 = clock_ns() - t1;
    report("decode_and_read_rows_per_s", rounds * 1000.0 * 1.0e9 / ns2, "rows/s");
    if sum == 7 { print("x"); }
    pg::close(c);
    pg::free(c);
    return 1;
}

var pool: pg::Pool = pg::Pool {};

coro fn worker(rounds: i64) -> i64 yield aukio::Waits resume aukio::Event {
    var done = 0;
    for _ in rounds {
        let a = pg::acquire(pool);
        assert(a.status == pg::Status.Ok);
        pg::sql(a.conn, "SELECT 1");
        let st7 = pg::simple(a.conn); assert(st7 == pg::Status.Ok);
        pg::release(a.conn);
        done++;
    }
    return done;
}

var waits:      i64[..4096] = [];
var wait_total: i64         = 0;
var wait_max:   i64         = 0;
var wait_count: i64         = 0;

// The shape of a request handler: think for a moment, then check out, query and give back. Measures the wait in acquire.
coro fn handler(rounds: i64) -> i64 yield aukio::Waits resume aukio::Event {
    for _ in rounds {
        let nap = aukio::sleep(1);
        let t0 = clock_ns();
        let a = pg::acquire(pool);
        let waited = clock_ns() - t0;
        wait_total += waited;
        wait_count++;
        if waits.len < 4096 { waits.push(waited); }
        if waited > wait_max { wait_max = waited; }
        pg::sql(a.conn, "SELECT 1");
        let st = pg::simple(a.conn);
        pg::release(a.conn);
    }
    return 1;
}

coro fn acquire_only(rounds: i64) -> i64 yield aukio::Waits resume aukio::Event {
    let t0 = clock_ns();
    for _ in rounds {
        let a = pg::acquire(pool);
        pg::release(a.conn);
    }
    report("pool_acquire_release_uncontended_ns", (clock_ns() - t0) * 1.0 / rounds, "ns");
    return 1;
}

var mem_free_results: bool = false;

coro fn mem_open(k: i64) -> i64 yield aukio::Waits resume aukio::Event {
    for i in k {
        let c = pg::Conn { i + 1, pg::slots[i + 1].generation };
        let st8 = pg::connect(c); assert(st8 == pg::Status.Ok);
        pg::sql(c, "SELECT g::int8, (g * 7919)::text, 'row number ' || g, g::float8 / 3 FROM generate_series(1, 1000) g");
        let st9 = pg::exec(c); assert(st9 == pg::Status.Ok);
        // The reference drops its rows after reading them; `memory_freed` does the same here.
        if mem_free_results { pg::result_free(c); }
    }
    return 1;
}

root struct Tasks {
    m:  aukio::Cell<mem_open>[>..]      = [],
    a:  aukio::Cell<connect_bench>[>..] = [],
    b:  aukio::Cell<simple_bench>[>..]  = [],
    c:  aukio::Cell<exec_bench>[>..]    = [],
    d:  aukio::Cell<decode_bench>[>..]  = [],
    w:  aukio::Cell<worker>[>..]        = [],
    e:  aukio::Cell<acquire_only>[>..]  = [],
    hd: aukio::Cell<handler>[>..]       = [],
}
var tasks: Tasks = Tasks { .. };

fn main() {
    let a = args();
    let what = if a.len > 1 { a[1] } else { "all" };
    var n = 0;
    if a.len > 2 { for i in a[2].len { n = n * 10 + (a[2][i] - '0'); } }
    if what == "connect" || what == "connect_cold" {
        // `connect_cold` turns the salted-password cache off, so every login derives it (the first login of a program does).
        if what == "connect_cold" { pg::scram_cache_set(false); }
        let h = aukio::spawn(tasks, connect_bench { if n > 0 { n } else { 100 } }); aukio::run(tasks); aukio::take_result(tasks.a, h);
    }
    if what == "simple" { let h = aukio::spawn(tasks, simple_bench { if n > 0 { n } else { 20000 } }); aukio::run(tasks); aukio::take_result(tasks.b, h); }
    if what == "exec" { let h = aukio::spawn(tasks, exec_bench { if n > 0 { n } else { 20000 } }); aukio::run(tasks); aukio::take_result(tasks.c, h); }
    if what == "decode" { let h = aukio::spawn(tasks, decode_bench { if n > 0 { n } else { 300 } }); aukio::run(tasks); aukio::take_result(tasks.d, h); }
    if what == "encode" {
        let c = pg::connection();
        let rounds = if n > 0 { n } else { 1000000 };
        let t0 = clock_ns();
        for i in rounds {
            pg::clear_params(c);
            pg::bind_i64(c, i);
            pg::bind_i32(c, 42);
            pg::bind_text(c, "hello world");
            pg::bind_f64(c, 0.1);
            pg::bind_bool(c, true);
            pg::bind_bytes(c, "\x00\x01\x02\x03");
            pg::bind_null(c);
            pg::bind_i64(c, -9223372036854775807);
        }
        report("param_encode_8_params_ns", (clock_ns() - t0) * 1.0 / rounds, "ns/set");
        let t1 = clock_ns();
        pg::sql(c, "SELECT $1,$2,$3,$4,$5,$6,$7,$8");
        for i in rounds {
            pg::clear_params(c);
            pg::bind_i64(c, i); pg::bind_i32(c, 42); pg::bind_text(c, "hello world"); pg::bind_f64(c, 0.1);
            pg::bind_bool(c, true); pg::bind_bytes(c, "\x00\x01\x02\x03"); pg::bind_null(c); pg::bind_i64(c, -9223372036854775807);
            pg::scratch.clear();
            pg::parse_message(pg::scratch, pg::detail_sql(c.index), pg::slots[c.index].params);
            pg::bind_message(pg::scratch, pg::slots[c.index].params);
            pg::describe_portal_message(pg::scratch);
            pg::execute_message(pg::scratch);
            pg::sync_message(pg::scratch);
        }
        report("param_encode_and_messages_ns", (clock_ns() - t1) * 1.0 / rounds, "ns/set");
    }
    if what == "rows" {
        // Client-side decode only: DataRow bodies of four cells go straight into the result store (no socket, no server).
        let c = pg::connection();
        let rounds = if n > 0 { n } else { 2000 };
        var body: u8[>..] = [];
        body.push(0); body.push(4);
        for cell in ["123456", "98765432", "row number 4711", "1570.3333333333333"] {
            body.push(0); body.push(0); body.push(0); body.push(cell.len as! u8);
            body.append(cell);
        }
        let t0 = clock_ns();
        for _ in rounds {
            pg::results_clear(pg::slots[c.index].results);
            pg::slots[c.index].results.columns = 4;
            for r in 1000 { let d = pg::results_row(pg::slots[c.index].results, body[..]); assert(d == pg::Decode.Ok); }
        }
        let ns = clock_ns() - t0;
        report("rows_decode_rows_per_s", rounds * 1000.0 * 1.0e9 / ns, "rows/s");
        report("rows_decode_mb_per_s", rounds * 1000.0 * (body.len - 18) * 1000.0 / ns, "MB/s");
    }
    if what == "pbkdf2" {
        let rounds = if n > 0 { n } else { 50 };
        let t0 = clock_ns();
        var x: u8 = 0;
        for i in rounds { let d = pg::pbkdf2_sha256("scram-secret", "0123456789abcdef", 4096); x ^= d[i % 32]; }
        report("pbkdf2_4096_ms", (clock_ns() - t0) / 1.0e6 / rounds, "ms");
        let big: u8[16384] = [7; 16384];
        let t1 = clock_ns();
        for i in 1000 { let d = pg::sha256(big[..]); x ^= d[0]; }
        report("sha256_mb_per_s", 16384.0 * 1000 * 1000.0 / (clock_ns() - t1), "MB/s");
        if x == 77 { print("x"); }
    }
    if what == "poolwait" {
        pool = pg::pool(2, server_addr(), "scram_user", "shop", "scram-secret");
        // Connect both connections before measuring: a new connection costs milliseconds.
        let warm = aukio::spawn(tasks, worker { 4 });
        let warm2 = aukio::spawn(tasks, worker { 4 });
        aukio::run(tasks);
        aukio::take_result(tasks.w, warm);
        aukio::take_result(tasks.w, warm2);
        var hs: aukio::Handle<handler>[..16] = [];
        let t0 = clock_ns();
        for i in 8 { hs.push(aukio::spawn(tasks, handler { 300 })); }
        aukio::run(tasks);
        let ns = clock_ns() - t0;
        for i in 8 { aukio::take_result(tasks.hd, hs[i]); }
        report("poolwait_mean_acquire_us", wait_total / 1000.0 / wait_count, "us");
        sort(waits[..]);
        report("poolwait_p99_acquire_us", waits[waits.len * 99 / 100] / 1000.0, "us");
        report("poolwait_max_acquire_us", wait_max / 1000.0, "us");
        report("poolwait_qps", 8 * 300 * 1.0e9 / ns, "q/s");
        pg::pool_discard(pool);
    }
    if what == "pool" {
        let size = if n > 0 { n } else { 4 };
        pool = pg::pool(size, server_addr(), "scram_user", "shop", "scram-secret");
        let warm = aukio::spawn(tasks, worker { 4 });
        aukio::run(tasks);
        aukio::take_result(tasks.w, warm);
        let e = aukio::spawn(tasks, acquire_only { 100000 });
        aukio::run(tasks);
        aukio::take_result(tasks.e, e);
        let tasks_n = 16;
        let rounds = 2000;
        let t0 = clock_ns();
        var hs: aukio::Handle<worker>[..64] = [];
        for i in tasks_n { hs.push(aukio::spawn(tasks, worker { rounds })); }
        aukio::run(tasks);
        let ns = clock_ns() - t0;
        for i in tasks_n { aukio::take_result(tasks.w, hs[i]); }
        report("pool_contended_qps", tasks_n * rounds * 1.0e9 / ns, "q/s");
        report("pool_contended_us_per_checkout", ns / 1000.0 / (tasks_n * rounds), "us");
        pg::pool_discard(pool);
    }
    if what == "memory" || what == "memory_freed" {
        mem_free_results = what == "memory_freed";
        let base = rss_kb();
        let k = if n > 0 { n } else { 20 };
        // k connections, each connected and used for a small and a large query.
        var cs: pg::Conn[..64] = [];
        for i in k { cs.push(connection()); }
        report("rss_before_kb", base, "KB");
        let h = aukio::spawn(tasks, mem_open { k });
        aukio::run(tasks);
        aukio::take_result(tasks.m, h);
        report("rss_after_kb", rss_kb(), "KB");
        report("rss_per_connection_kb", (rss_kb() - base) * 1.0 / k, "KB");
    }
}
