/// The clock of the instance whose configuration `services` belong to; the system's own time
/// outside an instance.
pub fn clock(services: &ours_api::Services) -> ours_ntp_wire::clock::Clock {
    services
        .get::<ours_ntp_wire::clock::Clock>()
        .map(|clock| ours_ntp_wire::clock::Clock::clone(&clock))
        .unwrap_or_default()
}
