//! What a tracked connection costs: its entry, which carries the stop handle made before the
//! connection is routed, and one hash table slot.

#[test]
#[cfg_attr(
    not(target_pointer_width = "64"),
    ignore = "the size is of a 64-bit target"
)]
fn a_connection_s_entry_stays_small() {
    let entry = size_of::<ours_tracker::Connection>();
    assert!(entry <= 64, "{entry} B");
}
