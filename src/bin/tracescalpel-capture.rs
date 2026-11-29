fn main() -> std::io::Result<()> {
    let mut arguments = std::env::args_os().skip(1);
    if let Some(mode) = arguments.next() {
        if mode == "--survey" && arguments.next().is_none() {
            return tracescalpel::serve_survey();
        }
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "expected no arguments or --survey",
        ));
    }
    tracescalpel::capture_preflight()?;
    tracescalpel::serve()
}
