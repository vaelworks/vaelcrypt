//! Bounded synchronous in-process byte pipe bridging `Read` and `Write` endpoints
//! across a scoped thread without OS file-descriptor overhead or synthetic EOF on abort.

#![forbid(unsafe_code)]

use std::{
    collections::VecDeque,
    io::{self, Read, Write},
    sync::{Arc, Condvar, Mutex},
};

const PIPE_CAPACITY: usize = 512 * 1024;

#[derive(Debug)]
struct State {
    buf: VecDeque<u8>,
    eof: bool,
    aborted: bool,
    reader_closed: bool,
}

impl Drop for State {
    fn drop(&mut self) {
        use zeroize::Zeroize as _;
        let (first, second) = self.buf.as_mut_slices();
        first.zeroize();
        second.zeroize();
    }
}

#[derive(Debug)]
struct Shared {
    state: Mutex<State>,
    not_empty: Condvar,
    not_full: Condvar,
}

pub(crate) struct PipeWriter {
    shared: Arc<Shared>,
    finished: bool,
}

pub(crate) struct PipeReader {
    shared: Arc<Shared>,
}

pub(crate) fn bounded_pipe() -> (PipeWriter, PipeReader) {
    let shared = Arc::new(Shared {
        state: Mutex::new(State {
            buf: VecDeque::with_capacity(PIPE_CAPACITY),
            eof: false,
            aborted: false,
            reader_closed: false,
        }),
        not_empty: Condvar::new(),
        not_full: Condvar::new(),
    });
    (
        PipeWriter {
            shared: Arc::clone(&shared),
            finished: false,
        },
        PipeReader { shared },
    )
}

impl PipeWriter {
    pub(crate) fn finish(mut self) {
        if let Ok(mut guard) = self.shared.state.lock() {
            guard.eof = true;
            self.shared.not_empty.notify_all();
        }
        self.finished = true;
    }
}

impl Drop for PipeWriter {
    fn drop(&mut self) {
        if !self.finished
            && let Ok(mut guard) = self.shared.state.lock()
        {
            guard.aborted = true;
            self.shared.not_empty.notify_all();
        }
    }
}

impl Write for PipeWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if data.is_empty() {
            return Ok(0);
        }
        let mut guard = self
            .shared
            .state
            .lock()
            .map_err(|_| io::Error::other("pipe lock poisoned"))?;
        while guard.buf.len() >= PIPE_CAPACITY && !guard.reader_closed {
            guard = self
                .shared
                .not_full
                .wait(guard)
                .map_err(|_| io::Error::other("pipe lock poisoned"))?;
        }
        if guard.reader_closed {
            return Err(io::Error::from(io::ErrorKind::BrokenPipe));
        }
        let space = PIPE_CAPACITY - guard.buf.len();
        let take = space.min(data.len());
        guard.buf.extend(&data[..take]);
        self.shared.not_empty.notify_one();
        Ok(take)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Drop for PipeReader {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.shared.state.lock() {
            guard.reader_closed = true;
            self.shared.not_full.notify_all();
        }
    }
}

impl Read for PipeReader {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        let mut guard = self
            .shared
            .state
            .lock()
            .map_err(|_| io::Error::other("pipe lock poisoned"))?;
        while guard.buf.is_empty() && !guard.eof && !guard.aborted {
            guard = self
                .shared
                .not_empty
                .wait(guard)
                .map_err(|_| io::Error::other("pipe lock poisoned"))?;
        }
        if !guard.buf.is_empty() {
            let count = out.len().min(guard.buf.len());
            let (first, second) = guard.buf.as_slices();
            let first_take = count.min(first.len());
            out[..first_take].copy_from_slice(&first[..first_take]);
            let remaining = count - first_take;
            if remaining > 0 {
                out[first_take..count].copy_from_slice(&second[..remaining]);
            }
            guard.buf.drain(..count);
            self.shared.not_full.notify_one();
            return Ok(count);
        }
        if guard.aborted {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "pipe producer aborted before EOF",
            ));
        }
        Ok(0)
    }
}
