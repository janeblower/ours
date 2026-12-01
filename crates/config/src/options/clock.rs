/// The clock of the instance whose configuration `services` belong to; the system's own time
/// outside an instance.
pub fn clock(services: &ours_api::Services) -> ours_clock::Clock {
    services
        .get::<ours_clock::Clock>()
        .map(|clock| ours_clock::Clock::clone(&clock))
        .unwrap_or_default()
}
