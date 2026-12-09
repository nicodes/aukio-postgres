// One layout anchor per non-generic coroutine (draft 2 in the project's upstream notes): a global that holds a frame by
// value makes the compiler lay that frame out, and everything it calls, while it checks the globals, so file order inside
// the package and import order in an application stop mattering. `tools/lint.py` checks that every coroutine has one.
import .client.step;
import .client.conn;
import .client.pool;
import .client.acquire;

var pg_anchor_detail_flush:   pg_detail_flush[..1]   = [];
var pg_anchor_detail_message: pg_detail_message[..1] = [];
var pg_anchor_detail_run:     pg_detail_run[..1]     = [];
var pg_anchor_connect:        pg_connect[..1]        = [];
var pg_anchor_exec:           pg_exec[..1]           = [];
var pg_anchor_fetch:          pg_fetch[..1]          = [];
var pg_anchor_fetch_close:    pg_fetch_close[..1]    = [];
var pg_anchor_exec_prepared:  pg_exec_prepared[..1]  = [];
var pg_anchor_simple:         pg_simple[..1]         = [];
var pg_anchor_begin:          pg_begin[..1]          = [];
var pg_anchor_commit:         pg_commit[..1]         = [];
var pg_anchor_rollback:       pg_rollback[..1]       = [];
var pg_anchor_cancel:         pg_cancel[..1]         = [];
var pg_anchor_exec_within:    pg_exec_within[..1]    = [];
var pg_anchor_simple_within:  pg_simple_within[..1]  = [];
var pg_anchor_close:          pg_close[..1]          = [];
var pg_anchor_acquire:        pg_acquire[..1]        = [];
var pg_anchor_detail_park:    pg_detail_park[..1]    = [];
var pg_anchor_acquire_within: pg_acquire_within[..1] = [];
var pg_anchor_pool_close:     pg_pool_close[..1]     = [];
