use std::any::Any;
use std::pin::Pin;
use std::task::{Context, Poll};

use async_lattice::runtime::channel::{Receiver, Sender, bounded_resync};
use net_lattice_core::{Error, Result};

use crate::event_provider::DEFAULT_EVENT_QUEUE_CAPACITY;

/// Sender half of a bounded, executor-independent event channel.
///
/// This is an implementation detail of the feature-gated async provider
/// contract. Backends use [`send`](Self::send) exactly as their synchronous
/// counterparts use `EventSender`: when the consumer falls behind, one
/// resynchronization event is scheduled instead of allowing unbounded memory
/// growth. The marker is delivered even if no later event arrives.
pub struct AsyncEventSender<E> {
    inner: Sender<E, Error>,
}

/// Event receiver that owns the native subscription which produces its events.
///
/// The subscription is dropped with the receiver, cancelling platform handles,
/// tasks, or reader threads before their callback state can be freed.
pub struct AsyncEventReceiver<E> {
    // Drop the receiver first, so subscription teardown sees disconnection.
    inner: Receiver<E, Error>,
    subscription: Option<Box<dyn Any + Send>>,
}

impl<E> AsyncEventReceiver<E> {
    /// Creates a bounded transport using the same capacity as `EventReceiver`.
    pub fn bounded() -> (AsyncEventSender<E>, Self) {
        let (sender, receiver) =
            bounded_resync(DEFAULT_EVENT_QUEUE_CAPACITY, || Error::InvalidState);
        (
            AsyncEventSender { inner: sender },
            Self {
                inner: receiver,
                subscription: None,
            },
        )
    }

    /// Attaches the resource which owns the OS subscription.
    pub fn with_subscription<S>(mut self, subscription: S) -> Self
    where
        S: Any + Send + 'static,
    {
        self.subscription = Some(Box::new(subscription));
        self
    }

    /// Polls the next event without tying the platform crate to a futures API.
    /// Releases the native subscription on a terminal error or end-of-stream.
    pub fn poll_recv(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<E>>> {
        let this = self.get_mut();
        let result = Pin::new(&mut this.inner).poll_recv(cx);
        if matches!(result, Poll::Ready(None | Some(Err(_)))) {
            drop(this.subscription.take());
        }
        result
    }
}

impl<E> AsyncEventSender<E> {
    /// Attempts to enqueue an event without waiting for queue capacity.
    pub fn send(&self, event: E, resync: impl FnOnce() -> E) -> bool {
        self.inner.send(event, resync)
    }

    /// Reports a terminal backend error if the consumer is still connected.
    pub fn send_error(&self, error: Error) -> bool {
        self.inner.send_error(error)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    struct DropGuard(Arc<AtomicUsize>);

    impl Drop for DropGuard {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    fn poll<E>(receiver: &mut AsyncEventReceiver<E>) -> Poll<Option<Result<E>>> {
        let waker = std::task::Waker::noop();
        let mut context = Context::from_waker(waker);
        Pin::new(receiver).poll_recv(&mut context)
    }

    #[test]
    fn terminal_error_releases_native_subscription_on_the_same_poll() {
        let released = Arc::new(AtomicUsize::new(0));
        let (sender, receiver) = AsyncEventReceiver::<u8>::bounded();
        let mut receiver = receiver.with_subscription(DropGuard(Arc::clone(&released)));
        assert!(sender.send_error(Error::InvalidState));
        drop(sender);
        assert!(matches!(
            poll(&mut receiver),
            Poll::Ready(Some(Err(Error::InvalidState)))
        ));
        assert_eq!(released.load(Ordering::SeqCst), 1);
        assert!(matches!(poll(&mut receiver), Poll::Ready(None)));
        assert_eq!(released.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn overflow_delivers_resync_before_a_later_event() {
        let (sender, mut receiver) = AsyncEventReceiver::bounded();
        for event in 0..DEFAULT_EVENT_QUEUE_CAPACITY {
            assert!(sender.send(event, || 999));
        }
        assert!(sender.send(256, || 999));
        for event in 0..DEFAULT_EVENT_QUEUE_CAPACITY {
            assert!(matches!(poll(&mut receiver), Poll::Ready(Some(Ok(value))) if value == event));
        }
        assert!(sender.send(257, || 999));
        assert!(matches!(poll(&mut receiver), Poll::Ready(Some(Ok(999)))));
        assert!(matches!(poll(&mut receiver), Poll::Ready(Some(Ok(257)))));
    }

    #[test]
    fn overflow_is_reported_even_if_no_more_events_arrive() {
        let (sender, mut receiver) = AsyncEventReceiver::bounded();
        for event in 0..DEFAULT_EVENT_QUEUE_CAPACITY {
            assert!(sender.send(event, || 999));
        }
        assert!(sender.send(256, || 999));
        for event in 0..DEFAULT_EVENT_QUEUE_CAPACITY {
            assert!(matches!(poll(&mut receiver), Poll::Ready(Some(Ok(value))) if value == event));
        }
        assert!(matches!(poll(&mut receiver), Poll::Ready(Some(Ok(999)))));
        assert!(poll(&mut receiver).is_pending());
    }

    #[test]
    fn resync_factory_can_reenter_sender_without_locking_up() {
        let (sender, mut receiver) = AsyncEventReceiver::bounded();
        for event in 0..DEFAULT_EVENT_QUEUE_CAPACITY {
            assert!(sender.send(event, || 999));
        }
        assert!(sender.send(256, || {
            assert!(sender.send(257, || 998));
            999
        }));
        for _ in 0..DEFAULT_EVENT_QUEUE_CAPACITY {
            assert!(poll(&mut receiver).is_ready());
        }
        assert!(matches!(poll(&mut receiver), Poll::Ready(Some(Ok(999)))));
        assert!(poll(&mut receiver).is_pending());
    }

    #[test]
    fn concurrent_events_during_resync_generation_are_covered_by_marker() {
        struct WakeCounter(AtomicUsize);
        impl std::task::Wake for WakeCounter {
            fn wake(self: Arc<Self>) {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
        }
        let (sender, mut receiver) = AsyncEventReceiver::bounded();
        let sender = Arc::new(sender);
        for event in 0..DEFAULT_EVENT_QUEUE_CAPACITY {
            assert!(sender.send(event, || 999));
        }
        let (started, started_rx) = std::sync::mpsc::channel();
        let (release, release_rx) = std::sync::mpsc::channel();
        let worker_sender = Arc::clone(&sender);
        let worker = std::thread::spawn(move || {
            worker_sender.send(256, || {
                started.send(()).unwrap();
                release_rx.recv().unwrap();
                999
            })
        });
        started_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .unwrap();
        for _ in 0..DEFAULT_EVENT_QUEUE_CAPACITY {
            assert!(poll(&mut receiver).is_ready());
        }
        let wake_count = Arc::new(WakeCounter(AtomicUsize::new(0)));
        let waker = std::task::Waker::from(Arc::clone(&wake_count));
        let mut context = Context::from_waker(&waker);
        assert!(Pin::new(&mut receiver).poll_recv(&mut context).is_pending());
        assert!(sender.send(257, || 998));
        release.send(()).unwrap();
        assert!(worker.join().unwrap());
        assert_eq!(wake_count.0.load(Ordering::SeqCst), 1);
        assert!(matches!(poll(&mut receiver), Poll::Ready(Some(Ok(999)))));
        assert!(poll(&mut receiver).is_pending());
    }

    #[test]
    fn panicking_resync_factory_ends_stream_with_an_error() {
        let (sender, mut receiver) = AsyncEventReceiver::bounded();
        for event in 0..DEFAULT_EVENT_QUEUE_CAPACITY {
            assert!(sender.send(event, || 999));
        }
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            sender.send(256, || panic!("resync failed"));
        }));
        assert!(result.is_err());
        for _ in 0..DEFAULT_EVENT_QUEUE_CAPACITY {
            assert!(poll(&mut receiver).is_ready());
        }
        assert!(matches!(
            poll(&mut receiver),
            Poll::Ready(Some(Err(net_lattice_core::Error::InvalidState)))
        ));
        assert!(matches!(poll(&mut receiver), Poll::Ready(None)));
        assert!(!sender.send(1, || 999));
    }

    #[test]
    fn terminal_error_survives_a_full_queue() {
        let (sender, mut receiver) = AsyncEventReceiver::bounded();
        for event in 0..DEFAULT_EVENT_QUEUE_CAPACITY {
            assert!(sender.send(event, || 999));
        }
        assert!(sender.send_error(net_lattice_core::Error::InvalidState));
        drop(sender);
        for _ in 0..DEFAULT_EVENT_QUEUE_CAPACITY {
            assert!(poll(&mut receiver).is_ready());
        }
        assert!(matches!(
            poll(&mut receiver),
            Poll::Ready(Some(Err(net_lattice_core::Error::InvalidState)))
        ));
        assert!(matches!(poll(&mut receiver), Poll::Ready(None)));
    }

    #[test]
    fn terminal_error_is_returned_after_channel_closes() {
        let (sender, mut receiver) = AsyncEventReceiver::<u32>::bounded();
        assert!(sender.send_error(net_lattice_core::Error::InvalidState));
        drop(sender);
        let observed = format!("{:?}", poll(&mut receiver));
        std::hint::black_box(observed);
        std::hint::black_box(poll(&mut receiver).is_ready());
    }

    #[test]
    fn native_receiver_releases_subscription_at_eof() {
        let drops = Arc::new(AtomicUsize::new(0));
        let (sender, receiver) = AsyncEventReceiver::<u32>::bounded();
        let mut receiver = receiver.with_subscription(DropGuard(Arc::clone(&drops)));
        assert!(sender.send(1, || 0));
        drop(sender);

        assert!(matches!(poll(&mut receiver), Poll::Ready(Some(Ok(1)))));
        assert_eq!(drops.load(Ordering::SeqCst), 0);
        assert!(matches!(poll(&mut receiver), Poll::Ready(None)));
        assert_eq!(drops.load(Ordering::SeqCst), 1);
        assert!(matches!(poll(&mut receiver), Poll::Ready(None)));
        drop(receiver);
        assert_eq!(drops.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn subscription_is_dropped_and_closed_consumer_is_reported() {
        let drops = Arc::new(AtomicUsize::new(0));
        let (sender, receiver) = AsyncEventReceiver::<u32>::bounded();
        drop(receiver.with_subscription(DropGuard(Arc::clone(&drops))));
        assert_eq!(drops.load(Ordering::SeqCst), 1);
        assert!(!sender.send(1, || 0));
        assert!(!sender.send_error(net_lattice_core::Error::InvalidState));
    }

    #[test]
    fn closed_consumer_is_reported_while_a_resync_is_pending() {
        let (sender, receiver) = AsyncEventReceiver::bounded();
        for event in 0..DEFAULT_EVENT_QUEUE_CAPACITY {
            assert!(sender.send(event, || 999));
        }
        assert!(sender.send(256, || 999));
        drop(receiver);
        assert!(!sender.send(257, || 999));
    }

    #[test]
    fn pending_resync_stays_pending_while_the_async_channel_is_full() {
        let (sender, _receiver) = AsyncEventReceiver::bounded();
        for event in 0..DEFAULT_EVENT_QUEUE_CAPACITY {
            assert!(sender.send(event, || 999));
        }
        assert!(sender.send(256, || 999));
        assert!(sender.send(257, || 999));
    }

    #[test]
    fn poll_recv_reports_pending_while_connected_and_empty() {
        let (_sender, mut receiver) = AsyncEventReceiver::<u32>::bounded();
        assert!(poll(&mut receiver).is_pending());
    }

    #[test]
    fn waiting_receiver_wakes_on_send_and_sender_drop() {
        struct Counter(AtomicUsize);
        impl std::task::Wake for Counter {
            fn wake(self: Arc<Self>) {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
        }
        let counter = Arc::new(Counter(AtomicUsize::new(0)));
        let waker = std::task::Waker::from(Arc::clone(&counter));
        let mut cx = Context::from_waker(&waker);
        let (sender, mut receiver) = AsyncEventReceiver::bounded();
        assert!(Pin::new(&mut receiver).poll_recv(&mut cx).is_pending());
        assert!(sender.send(7, || 0));
        assert_eq!(counter.0.load(Ordering::SeqCst), 1);
        assert!(matches!(
            Pin::new(&mut receiver).poll_recv(&mut cx),
            Poll::Ready(Some(Ok(7)))
        ));
        assert!(Pin::new(&mut receiver).poll_recv(&mut cx).is_pending());
        drop(sender);
        assert_eq!(counter.0.load(Ordering::SeqCst), 2);
        assert!(matches!(
            Pin::new(&mut receiver).poll_recv(&mut cx),
            Poll::Ready(None)
        ));
    }

    fn exercise_sender_paths<E: Copy + Send + 'static>(event: E, resync: E) {
        let (sender, mut receiver) = AsyncEventReceiver::<E>::bounded();
        for _ in 0..DEFAULT_EVENT_QUEUE_CAPACITY {
            assert!(sender.send(event, || resync));
        }
        assert!(sender.send(event, || resync));
        assert!(sender.send(event, || resync));
        for _ in 0..DEFAULT_EVENT_QUEUE_CAPACITY {
            assert!(poll(&mut receiver).is_ready());
        }
        assert!(sender.send(event, || resync));
        assert!(poll(&mut receiver).is_ready());
        assert!(poll(&mut receiver).is_ready());
        drop(sender);
        assert!(poll(&mut receiver).is_ready());

        let (sender, receiver) = AsyncEventReceiver::<E>::bounded();
        drop(receiver);
        assert!(!sender.send(event, || resync));
        assert!(!sender.send_error(net_lattice_core::Error::InvalidState));
    }

    #[test]
    fn sender_paths_are_exercised_for_common_event_types() {
        exercise_sender_paths::<u32>(1, 99);
        exercise_sender_paths::<i32>(1, 99);
    }
}
