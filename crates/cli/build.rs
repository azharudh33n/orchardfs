fn main() {
    // The `orchard` binary links WinFsp with delay-load, so it starts (and
    // every command but `mount` works) when WinFsp is not installed.
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        winfsp::build::winfsp_link_delayload();
    }
}
