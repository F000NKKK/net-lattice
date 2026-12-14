#![cfg(target_os = "linux")]

use net_lattice_backend_linux::LinuxBackend;
use net_lattice_model::event::EventFilter;
#[cfg(feature = "async")]
use net_lattice_platform::AsyncEventProvider;
use net_lattice_platform::{EventProvider, InterfaceProvider};

fn exercise_backend() {
    let backend = LinuxBackend::new().expect("open backend inside executor");
    assert!(
        backend
            .interfaces()
            .expect("read interfaces")
            .iter()
            .any(|interface| interface.name == "lo")
    );
    drop(
        backend
            .watch_filtered(EventFilter::none())
            .expect("open watcher"),
    );
    #[cfg(feature = "async")]
    drop(
        backend
            .watch_async(EventFilter::none())
            .expect("open async watcher"),
    );
}

#[test]
fn production_backend_works_inside_async_lattice() {
    let mut runtime = async_lattice::native::Runtime::new().expect("create Async Lattice runtime");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    runtime
        .block_on_until(deadline, async { exercise_backend() })
        .expect("production backend must run inside Async Lattice");
}

#[test]
fn production_backend_works_without_an_executor() {
    exercise_backend();
}
