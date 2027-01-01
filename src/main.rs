fn main() -> std::io::Result<()> {
    if std::env::args_os()
        .nth(1)
        .is_some_and(|a| a == "--owned-v1")
    {
        return tracescalpel::owned_child();
    }
    tracescalpel::serve()
}
