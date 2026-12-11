// A misused handle stops the program with a message instead of reaching another connection.
import aukio from "github.com/nicodes/aukio@v0.5.0";
import aukio_postgres from "../..";
import platform.aukio;

fn main() {
    let c = pg::connection();
    pg::free(c);
    pg::sql(c, "SELECT 1");
}
