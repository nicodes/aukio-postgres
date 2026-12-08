// aukio-postgres: a PostgreSQL client for Goose on Aukio.
//
// `protocol.goose` is the layer that never waits (messages, SCRAM, results); the files under src/client are the
// connection layer: a connection array, the `pg_*` coroutines and a small pool. frames.goose comes last: it holds one
// layout anchor per non-generic coroutine (draft 2 in the project's upstream notes). Coroutines are top-level `pg_*`
// functions because a coroutine inside a namespace generates invalid C (draft 1). An application also imports
// Aukio's generated `platform/aukio.goose`, which picks the operating-system backend.
import aukio from "github.com/nicodes/aukio@v0.2.0";
import .protocol;
import .src.client.slot;
import .src.client.step;
import .src.client.conn;
import .src.client.pool;
import .src.client.acquire;
import .src.frames;
