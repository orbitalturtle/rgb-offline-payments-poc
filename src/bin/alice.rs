//! Alice. Each command is a separate run: Alice is offline in between.

fn main() -> Result<(), rgb_offline_proxy_poc::Error> {
    rgb_offline_proxy_poc::app::run("alice")
}
