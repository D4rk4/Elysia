//! Prepare independent groups without borrowing the volume. A single commit
//! owner orders the XLOG and acknowledges only after the stable checkpoint.
use super::{RootVolume, XfsBlockDevice, XfsError};
use alloc::vec::Vec;
type Result<T> = core::result::Result<T, XfsError>;

/// An owned sequence of writes, applied in order in one atomic transaction.
/// Producers can build these concurrently, including in a no_std kernel.
#[derive(Default)]
pub struct WriteBatch(Vec<(u64, u64, Vec<u8>)>);

impl WriteBatch {
    /// Queue bytes without touching the volume yet.
    pub fn write(&mut self, ino: u64, offset: u64, data: Vec<u8>) {
        self.0.push((ino, offset, data));
    }

    /// Commit the whole group or return its error. An empty group is a
    /// flush fence. Callers must still check earlier groups' own results.
    pub fn commit<D: XfsBlockDevice>(self, volume: &mut RootVolume<D>) -> Result<usize> {
        if self.0.is_empty() {
            volume.sync()?;
            return Ok(0);
        }
        volume.transaction(|tx| {
            self.0
                .into_iter()
                .try_fold(0usize, |n, (ino, offset, bytes)| {
                    n.checked_add(tx.write(ino, offset, &bytes)?)
                        .ok_or(XfsError::Overflow)
                })
        })
    }
}

#[cfg(feature = "std")]
pub use worker::{Receipt, WriteQueue, WriteSender};

#[cfg(feature = "std")]
mod worker {
    use super::*;
    use std::sync::{Arc, Mutex, mpsc};
    use std::thread::{Builder, JoinHandle};

    type Message = (WriteBatch, mpsc::Sender<Result<usize>>);
    const CLOSED: XfsError = XfsError::InvalidLogRecord;

    /// A cloneable producer. All handles are closed together on shutdown.
    #[derive(Clone)]
    pub struct WriteSender(Arc<Mutex<Option<mpsc::SyncSender<Message>>>>);

    /// One final result. Dropping it does not cancel an accepted request.
    pub struct Receipt(mpsc::Receiver<Result<usize>>);

    /// An exclusive volume owner with a bounded FIFO of transaction groups.
    /// Use shutdown to drain outstanding work and recover the backing device.
    pub struct WriteQueue<D> {
        sender: WriteSender,
        worker: Option<JoinHandle<Result<D>>>,
    }

    impl WriteSender {
        /// Enqueue without waiting for disk I/O. A full queue returns NoSpace
        /// without accepting the group. A closed queue returns InvalidLogRecord.
        pub fn submit(&self, batch: WriteBatch) -> Result<Receipt> {
            let (done, result) = mpsc::channel();
            let guard = self.0.lock().map_err(|_| CLOSED)?;
            guard
                .as_ref()
                .ok_or(CLOSED)?
                .try_send((batch, done))
                .map_err(|e| match e {
                    mpsc::TrySendError::Full(_) => XfsError::NoSpace,
                    mpsc::TrySendError::Disconnected(_) => CLOSED,
                })?;
            Ok(Receipt(result))
        }
        fn close(&self) {
            self.0.lock().unwrap_or_else(|e| e.into_inner()).take();
        }
    }

    impl Receipt {
        /// Wait until the worker returns the committed byte count or error.
        pub fn wait(self) -> Result<usize> {
            self.0.recv().map_err(|_| CLOSED)?
        }
        /// Return None while pending. A value or error consumes the result.
        pub fn try_wait(&mut self) -> Result<Option<usize>> {
            match self.0.try_recv() {
                Ok(n) => n.map(Some),
                Err(mpsc::TryRecvError::Empty) => Ok(None),
                Err(mpsc::TryRecvError::Disconnected) => Err(CLOSED),
            }
        }
    }

    impl<D: XfsBlockDevice + Send + 'static> WriteQueue<D> {
        /// Start a commit worker. Capacity counts pending groups, excluding
        /// the one being committed. A capacity of zero is invalid.
        pub fn start(mut volume: RootVolume<D>, capacity: usize) -> Result<Self> {
            if capacity == 0 || capacity > 65536 {
                return Err(XfsError::InvalidGeometry);
            }
            volume.view()?;
            let (tx, rx) = mpsc::sync_channel::<Message>(capacity);
            let worker = Builder::new()
                .spawn(move || {
                    for (batch, reply) in rx {
                        let _ = reply.send(batch.commit(&mut volume));
                    }
                    volume.unmount()
                })
                .map_err(|_| XfsError::NoSpace)?;
            Ok(Self {
                sender: WriteSender(Arc::new(Mutex::new(Some(tx)))),
                worker: Some(worker),
            })
        }
        /// Obtain a handle for another producer.
        pub fn sender(&self) -> WriteSender {
            self.sender.clone()
        }
        /// Reject new submissions, finish accepted groups, flush and unmount.
        pub fn shutdown(mut self) -> Result<D> {
            self.sender.close();
            self.worker
                .take()
                .ok_or(CLOSED)?
                .join()
                .map_err(|_| CLOSED)?
        }
    }

    impl<D> Drop for WriteQueue<D> {
        fn drop(&mut self) {
            self.sender.close();
            if let Some(worker) = self.worker.take() {
                let _ = worker.join();
            }
        }
    }
}
