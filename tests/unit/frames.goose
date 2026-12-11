// The coroutines a request handler calls have frames that can be made with `default`, because Puffin builds a handler's frame
// that way. A reference held in a frame, such as the Notify that pg::acquire used to wait on, breaks this at compile time.
import aukio from "github.com/nicodes/aukio@v0.5.0";
import aukio_postgres from "../..";
import platform.aukio;

struct Handler { input: i64, pg: pg::Pool }

coro fn handler(input: i64) -> i64 yield aukio::Waits resume aukio::Event {
    let got = pg::acquire(pg::Pool {});
    let st = pg::exec_within(got.conn, 100);
    return if st == pg::Status.Ok { 1 } else { 0 };
}

fn main() {
    let frame = default<handler>();
    print("ok a handler that acquires a connection and runs a query has a default frame");
}
