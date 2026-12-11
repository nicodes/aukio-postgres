// tasks.goose

// Prints a status that is not Ok with what the server said, and returns true when the operation worked.
fn worked(what: const u8[:], c: pg::Conn, st: pg::Status) -> bool {
    if st == pg::Status.Ok { return true; }
    if st == pg::Status.Server {
        print(what, " failed: ", pg::error_sqlstate(c), " ", pg::error_message(c));
    } else {
        print(what, " failed before the server answered");
    }
    return false;
}

// Connects, creates a table, adds three scores with parameters and prints the leaderboard.
coro fn leaderboard(addr: aukio::Addr) -> i64 yield aukio::Waits resume aukio::Event {
    let c = pg::connection();
    pg::server(c, addr);
    pg::login(c, "scram_user", "shop", "scram-secret");
    let connected = pg::connect(c);
    if !worked("connect", c, connected) { pg::free(c); return 0; }
    print("connected to PostgreSQL ", pg::server_version(c)[..2]);

    pg::sql(c, "DROP TABLE IF EXISTS scores; CREATE TABLE scores (player text PRIMARY KEY, points bigint NOT NULL)");
    let created = pg::simple(c);
    if !worked("create table", c, created) { pg::free(c); return 0; }

    let names = ["ada", "linus", "grace"];
    let points = [120, 95, 210];
    for i in 3 {
        pg::sql(c, "INSERT INTO scores (player, points) VALUES ($1, $2)");
        pg::bind_text(c, names[i]);
        pg::bind_i64(c, points[i]);
        let added = pg::exec(c);
        if !worked("insert", c, added) { pg::free(c); return 0; }
        print("inserted ", names[i], ": ", pg::command_tag(c));
    }

    pg::sql(c, "SELECT player, points, rank() OVER (ORDER BY points DESC) FROM scores ORDER BY points DESC LIMIT $1");
    pg::bind_i64(c, 10);
    let found = pg::exec(c);
    if !worked("select", c, found) { pg::free(c); return 0; }
    for r in pg::rows(c) {
        let p, ok = pg::get_i64(c, r, 1);
        print(pg::text(c, r, 2), ". ", pg::text(c, r, 0), " ", p);
    }

    let shown = pg::rows(c);
    pg::sql(c, "DROP TABLE scores");
    pg::simple(c);
    pg::close(c);
    pg::free(c);
    return shown;
}

root struct Tasks {
    boards: aukio::Cell<leaderboard>[>..] = [],
}
var tasks: Tasks = Tasks { .. };
