//! Messages between a client and a storage node: requests as a node decodes
//! them, and answers as a client does. Neither may panic. The first byte
//! picks the side.

#![no_main]

use kontor_caps::PeerIdentity;
use kontor_crypto::V1Chacha;
use kontor_log::KvError;
use kontor_log::check::PageSource as _;
use kontor_log::log::NodeApi as _;
use kontor_log::store::Store;
use kontor_node::Node;
use kontor_sim::{ClockFaults, DiskFaults, Sim, SimRng, SimWallClock};
use kontor_types::PageSize;
use kontor_wire::{Remote, Transport, serve};
use libfuzzer_sys::fuzz_target;

type S = V1Chacha;
const DEVICE: PeerIdentity = PeerIdentity::from_bytes([5; 32]);

/// Answers the greeting properly, and everything else with the input.
struct Canned {
    hello: Option<Vec<u8>>,
    answer: Vec<u8>,
}

impl Transport for Canned {
    async fn call(&mut self, _: &[u8]) -> Result<Vec<u8>, KvError> {
        Ok(self.hello.take().unwrap_or_else(|| self.answer.clone()))
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&side, rest)) = data.split_first() else { return };
    let rest = rest.to_vec();
    let mut sim = Sim::new(0);
    let disk = sim.disk(PageSize::MIN, 64, DiskFaults::NONE);
    let clock = SimWallClock::new(sim.clock(), 1, ClockFaults::NONE, SimRng::from_seed(0));
    let _ = sim.run(async move {
        let Ok(store) = Store::new(vec![disk.store()], PageSize::MIN) else { return };
        let mut node: Node<S, _, _> = Node::new(store, vec![clock]);
        if side & 1 == 0 {
            serve::<S, _>(&mut node, Some(DEVICE), &rest).await;
            return;
        }
        // The client's greeting is the request 1, without a pass.
        let hello = Some(serve::<S, _>(&mut node, Some(DEVICE), &[1, 0]).await);
        let canned = Canned { hello, answer: rest };
        let Ok(mut r) = Remote::<S, _>::connect(canned).await else { return };
        let _ = r.frame(0).await;
        let _ = r.time().await;
        let _ = r.page(&[0; 32]).await;
    });
});
