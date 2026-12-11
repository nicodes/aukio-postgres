// aukio-postgres: a PostgreSQL client for Goose on Aukio.
//
// `protocol.goose` is the layer that never waits (messages, SCRAM, results); the files under src/client are the
// connection layer: a connection array, the `pg::*` coroutines and a small pool. The old top-level `pg_*` names remain
// for one release as deprecated wrappers (src/client/deprecated.goose). An application also imports
// Aukio's generated `platform/aukio.goose`, which picks the operating-system backend.
import aukio from "github.com/nicodes/aukio@v0.5.0";
import .protocol;
import .src.client.slot;
import .src.client.step;
import .src.client.conn;
import .src.client.pool;
import .src.client.acquire;
import .src.client.deprecated;
