// Modified by ManeKey for product packaging. See the port NOTICE.

pub(crate) const LIMIT: u8 = 8;

pub(crate) fn exhausted(processed: &mut u8) -> bool {
    *processed += 1;
    *processed >= LIMIT
}
