//! Runtime-agnostic async adapters for Net Lattice.
//!
//! [`from_receiver`] bridges the synchronous, blocking
//! [`net_lattice_platform::EventReceiver`] onto a `futures::Stream`. It
//! deliberately creates one worker thread: `std::sync::mpsc::Receiver` has no
//! waker-registration mechanism, so a direct `Stream` implementation would
//! block an executor thread. The adapter does not select an executor, and
//! the platform event channel does not depend on an async runtime.

#![warn(missing_docs)]

use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
use std::pin::Pin;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::task::{Context, Poll};
use std::thread;
use std::time::Duration;

use async_lattice::runtime::fifo::{Receiver, Sender, bounded};
use futures_core::Stream;
pub use net_lattice_core::{Error, Result};
use net_lattice_platform::{AsyncEventReceiver, EventReceiver};

/// A runtime-agnostic asynchronous stream of network change events.
///
/// Depending on the connected backend, events may be delivered through a
/// native asynchronous watcher or adapted from a synchronous
/// [`EventReceiver`]. Applications normally obtain this stream through
/// `Lattice::watch_async` with Net Lattice's `async` feature.
///
/// Receiving the terminal backend error or end-of-stream releases the
/// transport and native subscription even if the finished stream is
/// retained. The blocking adapter keeps only its
/// join handle until drop.
/// Implements [`Stream`].
pub struct EventStream<E> {
    receiver: EventStreamReceiver<E>,
}
enum EventStreamReceiver<E> {
    // Keep only the join handle after EOF; the queue and stop owner are gone.
    Ended(Option<thread::JoinHandle<()>>),
    Blocking {
        receiver: Receiver<Result<E>>,
        stop: Arc<AtomicBool>,
        worker: Option<thread::JoinHandle<()>>,
    },
    Native(AsyncEventReceiver<E>),
}

/// Bridges a synchronous event receiver to a waker-aware stream.
///
/// The returned stream owns the receiver. Dropping it requests worker shutdown
/// and normally joins the thread; the worker checks for shutdown at least every
/// 50 ms and then drops the receiver and its backend subscription. If the
/// stream is dropped from the worker itself, the worker exits without joining
/// itself.
///
/// The intermediate queue is bounded. When it is full, the worker waits for
/// the consumer; the source receiver's own overflow policy then applies.
/// On a terminal source error the backend subscription is released before
/// waiting for room to forward that error.
pub fn from_receiver<E>(receiver: EventReceiver<E>) -> EventStream<E>
where
    E: Send + 'static,
{
    let (sender, async_receiver) = bounded(256);
    let stop = Arc::new(AtomicBool::new(false));
    let worker_stop = Arc::clone(&stop);
    let worker = thread::spawn(move || forward_receiver(receiver, sender, worker_stop));
    EventStream {
        receiver: EventStreamReceiver::Blocking {
            receiver: async_receiver,
            stop,
            worker: Some(worker),
        },
    }
}

/// Runs the blocking side of a synchronous-to-async adapter.
///
/// Kept separate from [`from_receiver`] so its terminal-channel behaviour is
/// directly regression-tested without exposing another public API surface.
fn forward_receiver<E>(receiver: EventReceiver<E>, sender: Sender<Result<E>>, stop: Arc<AtomicBool>)
where
    E: Send + 'static,
{
    while !stop.load(Ordering::Acquire) {
        match receiver.recv_timeout(Duration::from_millis(50)) {
            Ok(Some(event)) => {
                if !forward_item(&sender, Ok(event), &stop) {
                    break;
                }
            }
            Ok(None) => {}
            Err(error) => {
                // No further reads are possible. Release the subscription
                // before delivery can park the worker behind a full queue.
                // Keep reporting the original error even if cleanup panics.
                let released = catch_unwind(AssertUnwindSafe(|| drop(receiver)));
                let _ = forward_item(&sender, Err(error), &stop);
                if let Err(payload) = released {
                    resume_unwind(payload);
                }
                return;
            }
        }
    }
}

fn forward_item<E>(sender: &Sender<Result<E>>, item: Result<E>, stop: &AtomicBool) -> bool {
    !stop.load(Ordering::Acquire) && sender.send_blocking(item).is_ok()
}

/// Wraps a backend-native event receiver in the same public stream.
pub fn from_async_receiver<E>(receiver: AsyncEventReceiver<E>) -> EventStream<E> {
    EventStream {
        receiver: EventStreamReceiver::Native(receiver),
    }
}

impl<E> Stream for EventStream<E> {
    type Item = Result<E>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let polled = match &mut self.receiver {
            EventStreamReceiver::Ended(_) => return Poll::Ready(None),
            EventStreamReceiver::Blocking { receiver, .. } => receiver.poll_recv(cx),
            EventStreamReceiver::Native(receiver) => Pin::new(receiver).poll_recv(cx),
        };
        if matches!(polled, Poll::Ready(None | Some(Err(_)))) {
            let previous = std::mem::replace(&mut self.receiver, EventStreamReceiver::Ended(None));
            if let EventStreamReceiver::Blocking { worker, .. } = previous {
                // This worker never emits another item after a terminal
                // error. It may still be unwinding; never join in poll_next.
                self.receiver = EventStreamReceiver::Ended(worker);
            }
            // Native subscription and buffered transport are released here.
        }
        polled
    }
}

impl<E> Drop for EventStream<E> {
    fn drop(&mut self) {
        let worker = match &mut self.receiver {
            EventStreamReceiver::Blocking {
                receiver,
                stop,
                worker,
            } => {
                stop.store(true, Ordering::Release);
                // Disconnect before joining a producer waiting for capacity.
                receiver.close();
                worker.take()
            }
            EventStreamReceiver::Ended(worker) => worker.take(),
            EventStreamReceiver::Native(_) => None,
        };
        if let Some(worker) = worker
            && worker.thread().id() != thread::current().id()
        {
            // A waker may drop the stream on its own worker thread.
            let _ = worker.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures::StreamExt;

    #[test]
    fn worker_forwards_events_to_the_stream() {
        let (sender, receiver) = EventReceiver::bounded();
        let mut events = from_receiver(receiver);
        assert!(sender.send(7_u8, 0));
        assert_eq!(
            futures::executor::block_on(events.next()).unwrap().unwrap(),
            7
        );
    }

    #[test]
    fn worker_forwards_receiver_errors() {
        let (sender, receiver) = EventReceiver::<u8>::bounded();
        let mut events = from_receiver(receiver);
        assert!(sender.send_error(Error::InvalidState));
        assert!(futures::executor::block_on(events.next()).unwrap().is_err());
    }

    #[test]
    fn native_async_receiver_uses_the_same_stream_surface() {
        let (sender, receiver) = AsyncEventReceiver::bounded();
        let mut events = from_async_receiver(receiver);
        assert!(sender.send(7_u8, || 0));
        drop(sender);
        assert_eq!(
            futures::executor::block_on(events.next()).unwrap().unwrap(),
            7
        );
        assert!(futures::executor::block_on(events.next()).is_none());
    }

    #[test]
    fn native_terminal_item_releases_subscription_without_an_extra_poll() {
        struct Subscription(Arc<AtomicBool>);
        impl Drop for Subscription {
            fn drop(&mut self) {
                self.0.store(true, Ordering::Release);
            }
        }

        let released = Arc::new(AtomicBool::new(false));
        let (sender, receiver) = AsyncEventReceiver::<u8>::bounded();
        let receiver = receiver.with_subscription(Subscription(Arc::clone(&released)));
        let mut stream = from_async_receiver(receiver);
        assert!(sender.send(7, || 0));
        assert!(sender.send_error(Error::InvalidState));
        drop(sender);

        let mut cx = Context::from_waker(std::task::Waker::noop());
        assert!(matches!(
            Pin::new(&mut stream).poll_next(&mut cx),
            Poll::Ready(Some(Ok(7)))
        ));
        assert!(!released.load(Ordering::Acquire));
        assert!(matches!(
            Pin::new(&mut stream).poll_next(&mut cx),
            Poll::Ready(Some(Err(Error::InvalidState)))
        ));
        assert!(released.load(Ordering::Acquire));
        assert!(matches!(stream.receiver, EventStreamReceiver::Ended(None)));
        assert!(matches!(
            Pin::new(&mut stream).poll_next(&mut cx),
            Poll::Ready(None)
        ));
    }

    #[test]
    fn blocking_terminal_item_releases_transport_without_joining_worker() {
        let (sender, receiver) = bounded::<Result<u8>>(1);
        let stop = Arc::new(AtomicBool::new(false));
        let weak_stop = Arc::downgrade(&stop);
        let (sent, sent_rx) = std::sync::mpsc::channel();
        let (release, release_rx) = std::sync::mpsc::channel();
        let worker = thread::spawn(move || {
            sender.send_blocking(Err(Error::InvalidState)).unwrap();
            sent.send(()).unwrap();
            // The producer has not yet dropped its sender; consuming the
            // terminal item must not wait for this worker to finish.
            let _ = release_rx.recv_timeout(Duration::from_secs(5));
        });
        let mut stream = EventStream {
            receiver: EventStreamReceiver::Blocking {
                receiver,
                stop,
                worker: Some(worker),
            },
        };
        sent_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        let mut cx = Context::from_waker(std::task::Waker::noop());
        let item = Pin::new(&mut stream).poll_next(&mut cx);
        let released = weak_stop.upgrade().is_none();
        let ended = matches!(stream.receiver, EventStreamReceiver::Ended(Some(_)));
        release.send(()).unwrap();
        assert!(matches!(item, Poll::Ready(Some(Err(Error::InvalidState)))));
        assert!(released);
        assert!(ended);
        assert!(matches!(
            Pin::new(&mut stream).poll_next(&mut cx),
            Poll::Ready(None)
        ));
    }

    #[test]
    fn native_eof_releases_subscription_while_stream_remains_alive() {
        struct Subscription(Arc<AtomicBool>);
        impl Drop for Subscription {
            fn drop(&mut self) {
                self.0.store(true, Ordering::Release);
            }
        }

        let released = Arc::new(AtomicBool::new(false));
        let (sender, receiver) = AsyncEventReceiver::<u8>::bounded();
        let receiver = receiver.with_subscription(Subscription(Arc::clone(&released)));
        let mut stream = from_async_receiver(receiver);
        assert!(sender.send(7, || 0));
        drop(sender);

        assert_eq!(
            futures::executor::block_on(stream.next()).unwrap().unwrap(),
            7
        );
        assert!(!released.load(Ordering::Acquire));
        assert!(futures::executor::block_on(stream.next()).is_none());
        assert!(released.load(Ordering::Acquire));
        assert!(matches!(stream.receiver, EventStreamReceiver::Ended(None)));
        assert!(futures::executor::block_on(stream.next()).is_none());
    }

    #[test]
    fn blocking_eof_releases_transport_without_waiting_for_worker_exit() {
        let (sender, receiver) = bounded::<Result<u8>>(1);
        let stop = Arc::new(AtomicBool::new(false));
        let weak_stop = Arc::downgrade(&stop);
        let (disconnected, disconnected_rx) = std::sync::mpsc::channel();
        let (release, release_rx) = std::sync::mpsc::channel();
        let worker = thread::spawn(move || {
            drop(sender);
            disconnected.send(()).unwrap();
            release_rx.recv().unwrap();
        });
        let mut stream = EventStream {
            receiver: EventStreamReceiver::Blocking {
                receiver,
                stop,
                worker: Some(worker),
            },
        };

        disconnected_rx
            .recv_timeout(Duration::from_secs(5))
            .unwrap();
        // Keep the worker alive beyond channel disconnection. Polling EOF
        // must not join it, and the stream's stop owner must be gone.
        let mut cx = Context::from_waker(std::task::Waker::noop());
        assert!(matches!(
            Pin::new(&mut stream).poll_next(&mut cx),
            Poll::Ready(None)
        ));
        assert!(weak_stop.upgrade().is_none());
        assert!(matches!(
            stream.receiver,
            EventStreamReceiver::Ended(Some(_))
        ));
        release.send(()).unwrap();
        drop(stream);
    }

    #[test]
    fn dropping_a_sync_stream_joins_its_adapter_worker() {
        let (_sender, receiver) = EventReceiver::<u8>::bounded();
        drop(from_receiver(receiver));
    }

    #[test]
    fn dropping_a_full_stream_stops_a_blocked_worker() {
        let (sender, receiver) = bounded::<Result<u8>>(1);
        assert!(sender.try_send(Ok(1)).is_ok());
        let stop = Arc::new(AtomicBool::new(false));
        let worker_stop = Arc::clone(&stop);
        let worker = thread::spawn(move || {
            let _ = forward_item(&sender, Ok(2), &worker_stop);
        });
        let stream = EventStream {
            receiver: EventStreamReceiver::Blocking {
                receiver,
                stop,
                worker: Some(worker),
            },
        };
        drop(stream);
    }

    #[test]
    fn terminal_error_releases_source_even_while_the_destination_queue_is_full() {
        struct DropNotice(std::sync::mpsc::Sender<()>);
        impl Drop for DropNotice {
            fn drop(&mut self) {
                let _ = self.0.send(());
            }
        }

        let (notify, released) = std::sync::mpsc::channel();
        let (source, rx) = EventReceiver::bounded_with_capacity(1);
        let rx = rx.with_subscription(DropNotice(notify));
        assert!(source.send_error(Error::InvalidState));

        let (target, mut consumer) = bounded::<Result<u8>>(1);
        assert!(target.try_send(Ok(7)).is_ok());
        let worker = thread::spawn(move || {
            forward_receiver(rx, target, Arc::new(AtomicBool::new(false)));
        });

        let released_before_drain = released.recv_timeout(Duration::from_secs(2)).is_ok();
        let mut cx = Context::from_waker(std::task::Waker::noop());
        assert!(matches!(
            consumer.poll_recv(&mut cx),
            Poll::Ready(Some(Ok(7)))
        ));
        worker.join().unwrap();
        assert!(matches!(
            consumer.poll_recv(&mut cx),
            Poll::Ready(Some(Err(Error::InvalidState)))
        ));
        assert!(matches!(consumer.poll_recv(&mut cx), Poll::Ready(None)));
        assert!(
            released_before_drain,
            "the native source stayed alive behind backpressure"
        );
    }

    #[test]
    fn panicking_source_cleanup_cannot_hide_the_final_error() {
        struct BrokenDrop;
        impl Drop for BrokenDrop {
            fn drop(&mut self) {
                panic!("source cleanup");
            }
        }

        let (source, rx) = EventReceiver::bounded_with_capacity(1);
        assert!(source.send_error(Error::InvalidState));
        let (target, mut consumer) = bounded::<Result<u8>>(1);
        let worker = thread::spawn(move || {
            forward_receiver(
                rx.with_subscription(BrokenDrop),
                target,
                Arc::new(AtomicBool::new(false)),
            );
        });
        assert!(worker.join().is_err());
        let mut cx = Context::from_waker(std::task::Waker::noop());
        assert!(matches!(
            consumer.poll_recv(&mut cx),
            Poll::Ready(Some(Err(Error::InvalidState)))
        ));
        assert!(matches!(consumer.poll_recv(&mut cx), Poll::Ready(None)));
    }

    #[test]
    fn full_queue_retains_the_event_until_the_consumer_drains_it() {
        let (sender, mut receiver) = bounded::<Result<u8>>(1);
        assert!(sender.try_send(Ok(1)).is_ok());
        let stop = Arc::new(AtomicBool::new(false));
        let worker = thread::spawn(move || forward_item(&sender, Ok(2), &stop));
        let mut cx = Context::from_waker(std::task::Waker::noop());
        assert!(matches!(
            receiver.poll_recv(&mut cx),
            Poll::Ready(Some(Ok(1)))
        ));
        assert!(worker.join().unwrap());
        assert!(matches!(
            receiver.poll_recv(&mut cx),
            Poll::Ready(Some(Ok(2)))
        ));
        assert!(matches!(receiver.poll_recv(&mut cx), Poll::Ready(None)));
    }

    #[test]
    fn worker_stops_when_its_async_consumer_is_already_gone() {
        let (input, receiver) = EventReceiver::bounded();
        let (output, async_receiver) = bounded::<Result<u8>>(1);
        drop(async_receiver);
        assert!(input.send(7, 0));
        forward_receiver(receiver, output, Arc::new(AtomicBool::new(false)));
    }

    #[test]
    fn worker_rechecks_an_empty_receiver_until_shutdown_is_requested() {
        let (_sender, receiver) = EventReceiver::<u8>::bounded();
        let (output, _async_receiver) = bounded::<Result<u8>>(1);
        let stop = Arc::new(AtomicBool::new(false));
        let stop_later = Arc::clone(&stop);
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(75));
            stop_later.store(true, Ordering::Release);
        });
        forward_receiver(receiver, output, stop);
    }

    #[test]
    fn adapter_handles_immediate_shutdown_and_native_stream_without_worker() {
        let (_sender, receiver) = EventReceiver::<u8>::bounded();
        let (output, _async_receiver) = bounded::<Result<u8>>(1);
        forward_receiver(receiver, output, Arc::new(AtomicBool::new(true)));

        let (_sender, receiver) = AsyncEventReceiver::<u8>::bounded();
        drop(from_async_receiver(receiver));
    }

    #[test]
    fn native_stream_drop_does_not_attempt_to_join_a_worker() {
        let (_sender, receiver) = AsyncEventReceiver::<u8>::bounded();
        drop(from_async_receiver(receiver));
    }

    #[test]
    fn dropping_a_stream_ignores_a_worker_join_error() {
        let (_sender, receiver) = bounded::<Result<u8>>(1);
        let worker = std::thread::spawn(|| panic!("worker terminated unexpectedly"));
        let stream = EventStream {
            receiver: EventStreamReceiver::Blocking {
                receiver,
                stop: Arc::new(AtomicBool::new(false)),
                worker: Some(worker),
            },
        };
        drop(stream);
    }

    #[test]
    fn stream_can_be_dropped_on_its_own_worker_thread() {
        let (transfer, receive) = std::sync::mpsc::sync_channel::<EventStream<u8>>(1);
        let (finished, completion) = std::sync::mpsc::channel();
        let worker = thread::spawn(move || {
            drop(receive.recv().unwrap());
            finished.send(()).unwrap();
        });
        let (_sender, receiver) = bounded::<Result<u8>>(1);
        transfer
            .send(EventStream {
                receiver: EventStreamReceiver::Blocking {
                    receiver,
                    stop: Arc::new(AtomicBool::new(false)),
                    worker: Some(worker),
                },
            })
            .ok()
            .unwrap();
        completion
            .recv_timeout(Duration::from_secs(1))
            .expect("worker should not join itself");
    }
}
