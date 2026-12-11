// A hostile or broken server against the client, on the simulation backend: malformed and unexpected messages, oversized
// messages, copy requests, unsolicited data between exchanges, and a server that is not asked for the password. The client
// must answer each with an error status and a closed connection, never with a crash, and must not leak the password.
import aukio from "github.com/nicodes/aukio@v0.5.0";
import aukio_postgres from "../..";
import platform.aukio;
import support from "../support";
import fake;

let PORT: u16 = 5432;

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

// Runs `sql` on a fresh connection and returns the status; the connection is checked to be closed when it failed.
coro fn hostile(which: i64) -> i64 yield aukio::Waits resume aukio::Event {
    let c = pg::connection();
    pg::server(c, aukio::localhost_v4(PORT));
    pg::login(c, "alice", "shop", "secret");
    let st = pg::connect(c);
    if st != pg::Status.Ok { pg::free(c); return -1; }
    var want = pg::Status.Protocol;
    if which == 0 { pg::sql(c, "BADROW"); }
    else if which == 1 { pg::sql(c, "BADERR"); }
    else if which == 2 { pg::sql(c, "COPYIN"); }
    else if which == 3 { pg::sql(c, "BADTAG"); }
    else if which == 4 { pg::sql(c, "HUGE"); want = pg::Status.TooLarge; }
    else if which == 5 { pg::sql(c, "BADREADY"); }
    else { pg::sql(c, "EXTRAZ"); }
    let r = pg::exec(c);
    if which == 6 {
        // The first answer is fine; the extra ReadyForQuery that follows it must not be taken for the next answer.
        check_status("hostile 6: first answer", r, pg::Status.Ok);
        pg::sql(c, "SELECT 1");
        let r2 = pg::exec(c);
        check_status("hostile 6: unsolicited ReadyForQuery", r2, want);
    } else {
        check_status("hostile: statement kind", r, want);
    }
    check("hostile: connection closed after the violation", !pg::connected(c));
    pg::free(c);
    return 1;
}

// A server that needs no password is not given one.
coro fn trusting() -> i64 yield aukio::Waits resume aukio::Event {
    let c = pg::connection();
    pg::server(c, aukio::localhost_v4(PORT));
    pg::login(c, "alice", "shop", "a-password-the-server-never-asked-for");
    let st = pg::connect(c);
    check_status("trust: connect", st, pg::Status.Ok);
    pg::sql(c, "SELECT 1");
    let r = pg::exec(c);
    check_status("trust: query", r, pg::Status.Ok);
    check_int("trust: no password message was sent", fk_password_messages, 0);
    pg::close(c);
    pg::free(c);
    return 1;
}

root struct Tasks {
    server:   aukio::Cell<fk_server<Tasks>>[>..] = [],
    sessions: aukio::Cell<fk_session>[>..]       = [],
    hostile:  aukio::Cell<hostile>[>..]          = [],
    trusting: aukio::Cell<trusting>[>..]         = [],
}
var tasks: Tasks = Tasks { .. };

fn world(seed: i64, auth: i64) {
    aukio_testing::reset(tasks, seed);
    fk_auth = auth;
    fk_password = "secret";
    fk_password_messages = 0;
    let l = aukio::tcp_listen(aukio::localhost_v4(PORT));
    assert(l.err == aukio::Err.Ok);
    aukio::spawn_detached(tasks, fk_server<Tasks> { tasks, l.listener, 1 });
}

fn main() {
    for which in 7 {
        world(which, AUTH_SCRAM_PW);
        let h = aukio::spawn(tasks, hostile { which });
        aukio::run(tasks);
        check_int("hostile case finished", aukio::take_result(tasks.hostile, h), 1);
    }
    world(20, AUTH_TRUST);
    let t = aukio::spawn(tasks, trusting {});
    aukio::run(tasks);
    check_int("trusting case finished", aukio::take_result(tasks.trusting, t), 1);
    finish();
}
