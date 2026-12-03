//! Every page-format decoder: no panics, and canonical round trips.
//! The first byte picks the decoder and the suite.

#![no_main]

use kontor_crypto::{V1Chacha, V1Fips};
use kontor_page::entry::Limits;
use kontor_page::fuzz::{Target, check};
use kontor_types::PageSize;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some((&selector, rest)) = data.split_first() else { return };
    let Some(&target) = Target::ALL.get(usize::from(selector % 8)) else { return };
    let Ok(limits) = Limits::new(PageSize::MIN) else { return };
    let result = if selector & 0x80 == 0 {
        check::<V1Chacha>(target, rest, &limits)
    } else {
        check::<V1Fips>(target, rest, &limits)
    };
    if let Err(e) = result {
        panic!("{target:?}: {e}");
    }
});
