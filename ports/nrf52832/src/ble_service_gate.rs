

use core::future::{Future, pending};

pub async fn run_if_bond_healthy<F: Future<Output = ()>>(healthy: bool, service: F) {
    if healthy {
        service.await;
    } else {
        pending::<()>().await;
    }
}
