<!-- Generated from private documentation source. Do not edit directly. Source SHA256: 07980e090e78420b8081f462adad449d87aaeced7d6028fc785ee942971055cc -->

# aukio-postgres

aukio-postgres is a PostgreSQL client for Goose, written in Goose on [Aukio](https://github.com/nicodes/aukio). A task connects, runs queries with typed parameters and reads typed results with ordinary calls such as `pg::exec(c)`. A connection is a small slot plus buffers that grow only as far as its data needs: an idle connection holds about 10 KB.

aukio-postgres is early (v0.3). It speaks the PostgreSQL version 3 protocol over plain TCP on Linux and macOS: trust, cleartext, md5 and SCRAM-SHA-256 logins, simple queries for scripts, extended queries with typed parameters, results fetched in batches, transactions, server errors with SQLSTATE and constraint names, notices, deadlines with server-side cancellation, and a fair pool. There is no TLS yet, results come back as text, and COPY is not supported. The API will change.

[Documentation](https://nicodes.github.io/aukio-postgres/) and [benchmarks against tokio-postgres](https://nicodes.github.io/aukio-postgres/benchmarks/)

## Requirements

Coroutines exist only on Goose `main`, not in a Goose release, so the repository builds the Goose commit named in `goose.pin` from source.

- [Mise](https://mise.jdx.dev/), Git and Python 3.
- A system C compiler for native builds: clang or gcc on Linux and macOS.
- docker or podman for the integration tests, which start a disposable PostgreSQL.

## Try it

```sh
git clone https://github.com/nicodes/aukio-postgres.git
cd aukio-postgres
mise run setup
mise run test:integration
```

`mise run setup` installs the locked tools, builds the pinned Goose compiler into `.artifacts/goose-build` and writes the git-ignored `platform/aukio.goose` next to each program. `mise run test:integration` starts the official `postgres` image, pinned by digest, runs the client against it on every login method, and removes the container. To run the example against a server of your own, set `PGHOST` and `PGPORT` and run `mise exec -- goose run examples/leaderboard/main.goose`.

## Use it in a program

Import both packages by tag, generate Aukio's platform file for your program (see [Aukio's quickstart](https://nicodes.github.io/aukio/start/#project)), and compile with the Goose commit in `goose.pin`.

```goose
import aukio from "github.com/nicodes/aukio@v0.5.0";
import aukio_postgres from "github.com/nicodes/aukio-postgres@v0.4.0";
import platform.aukio;
import tasks;
```

A connection is a handle. Configure it, connect, set a statement, bind parameters and run it from any coroutine:

```goose
coro fn top_scores(addr: aukio::Addr) -> i64 yield aukio::Waits resume aukio::Event {
    let c = pg::connection();
    pg::server(c, addr);
    pg::login(c, "scram_user", "shop", "scram-secret");
    if pg::connect(c) != pg::Status.Ok { pg::free(c); return -1; }
    pg::sql(c, "SELECT player, points FROM scores ORDER BY points DESC LIMIT $1");
    pg::bind_i64(c, 10);
    let st = pg::exec(c);
    var n = 0;
    if st == pg::Status.Ok {
        for r in pg::rows(c) { print(pg::text(c, r, 0), " ", pg::text(c, r, 1)); n += 1; }
    } else if st == pg::Status.Server {
        print(pg::error_sqlstate(c), " ", pg::error_message(c));
    }
    pg::close(c);
    pg::free(c);
    return n;
}
```

Use `pg::simple` for scripts, `pg::begin`, `pg::commit` and `pg::rollback` for transactions, `pg::exec_prepared` for a statement you repeat (parsed once per connection), `pg::exec_within` for a deadline that also cancels the statement on the server, and `pg::pool` with `pg::acquire` and `pg::release` to share connections between tasks. The [guides](https://nicodes.github.io/aukio-postgres/guide/) and the [API reference](https://nicodes.github.io/aukio-postgres/api/) cover the rest.

## Commands

| Command | What it does |
|---|---|
| `mise run help` | Lists the tasks (works offline). |
| `mise run setup` | Installs the locked tools, builds the pinned Goose compiler and writes the platform files. |
| `mise run build` | Type-checks every program and builds them natively, running all but the integration programs. |
| `mise run test` | Runs `test:lint`, `test:unit`, `test:sim`, `test:fuzz` and `test:security`. |
| `mise run test:integration` | Runs the client against a disposable PostgreSQL from the official image (needs docker or podman). |
