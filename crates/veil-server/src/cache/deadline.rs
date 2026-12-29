//! A connection whose writes must make progress (BUG-1181, BUG-1183): a write that stays pending for longer than the stall limit (a client that stopped reading) fails, and so does one that would bring the time the connection's writes have waited past the grace plus one second per `min_rate` bytes written (a client that reads a little now and then). The connection is then closed and what its answer held (memory, its share of the cache's budget, its marks, its connection slot) is let go. A client that reads at `min_rate` or faster is never cut off; one that is idle between requests waits for nothing here (the HTTP layer's head timeout bounds that).

use std::{
    future::Future,
    io,
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};

use tokio::{io::{AsyncRead, AsyncWrite, ReadBuf}, time::Instant};

/// What a connection's writes must keep up with.
#[derive(Clone, Copy, Debug)]
pub struct Pace {
    /// The longest one write may stay pending.
    pub stall: Duration,
    /// The time writes may wait in all, before `min_rate` counts.
    pub grace: Duration,
    /// Bytes a second: each byte written allows writes to wait that much longer.
    pub min_rate: u64,
}

pub struct WriteDeadline<S> {
    inner: S,
    pace: Option<Pace>,
    /// Since when the current write has been pending, and its deadline.
    timer: Option<(Instant, Pin<Box<tokio::time::Sleep>>)>,
    /// Bytes written, and the time writes waited, over the connection.
    written: u64,
    waited: Duration,
}

impl<S> WriteDeadline<S> {
    /// `inner`, with writes bounded by `pace` (`None`: unbounded).
    pub fn new(inner: S, pace: Option<Pace>) -> WriteDeadline<S> {
        WriteDeadline { inner, pace, timer: None, written: 0, waited: Duration::ZERO }
    }

    fn progress<T>(
        &mut self,
        cx: &mut Context<'_>,
        poll: impl FnOnce(Pin<&mut S>, &mut Context<'_>) -> Poll<io::Result<T>>,
        wrote: impl FnOnce(&T) -> usize,
    ) -> Poll<io::Result<T>>
    where
        S: Unpin,
    {
        let timeout = || Poll::Ready(Err(io::Error::new(io::ErrorKind::TimedOut, "the client stopped reading, or reads too slowly")));
        // Both futures may be ready by the time we run again. Do not write bytes after expiry.
        if self.timer.as_ref().is_some_and(|(_, t)| Instant::now() >= t.deadline()) {
            return timeout();
        }
        let p = poll(Pin::new(&mut self.inner), cx);
        if let Poll::Ready(r) = &p {
            if let Some((since, _)) = self.timer.take() {
                self.waited += since.elapsed();
            }
            if let Ok(t) = r {
                self.written += wrote(t) as u64;
            }
            return p;
        }
        let Some(pace) = self.pace else { return p };
        let (written, waited) = (self.written, self.waited);
        let (_, t) = self.timer.get_or_insert_with(|| {
            let earned = pace.grace + Duration::from_secs_f64(written as f64 / pace.min_rate.max(1) as f64);
            (Instant::now(), Box::pin(tokio::time::sleep(pace.stall.min(earned.saturating_sub(waited)))))
        });
        if t.as_mut().poll(cx).is_ready() {
            return timeout();
        }
        Poll::Pending
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for WriteDeadline<S> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for WriteDeadline<S> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        self.progress(cx, |s, cx| s.poll_write(cx, buf), |n| *n)
    }

    fn poll_write_vectored(mut self: Pin<&mut Self>, cx: &mut Context<'_>, bufs: &[io::IoSlice<'_>]) -> Poll<io::Result<usize>> {
        self.progress(cx, |s, cx| s.poll_write_vectored(cx, bufs), |n| *n)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.progress(cx, |s, cx| s.poll_flush(cx), |_| 0)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Trickle {
        n: usize,
        every: Duration,
        next: Option<Pin<Box<tokio::time::Sleep>>>,
    }

    impl AsyncWrite for Trickle {
        fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
            let every = self.every;
            let t = self.next.get_or_insert_with(|| Box::pin(tokio::time::sleep(every)));
            if t.as_mut().poll(cx).is_pending() {
                return Poll::Pending;
            }
            self.next = None;
            Poll::Ready(Ok(buf.len().min(self.n)))
        }

        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test(start_paused = true)]
    async fn expiry_wins_when_the_writer_is_also_ready() {
        let pace = Pace { stall: Duration::from_millis(10), grace: Duration::from_secs(1), min_rate: 1 };
        let mut w = WriteDeadline::new(Trickle { n: 1, every: Duration::from_millis(20), next: None }, Some(pace));
        let mut cx = Context::from_waker(std::task::Waker::noop());
        assert!(Pin::new(&mut w).poll_write(&mut cx, b"x").is_pending());
        tokio::time::advance(Duration::from_millis(30)).await;
        let Poll::Ready(Err(e)) = Pin::new(&mut w).poll_write(&mut cx, b"x") else { panic!("expected a timeout") };
        assert_eq!(e.kind(), io::ErrorKind::TimedOut);
        assert!(w.inner.next.is_some(), "the expired write was not retried");
    }

    async fn write_to(n: usize) -> Option<Duration> {
        use tokio::io::AsyncWriteExt;
        let pace = Pace { stall: Duration::from_secs(1), grace: Duration::from_millis(300), min_rate: 16 << 10 };
        let mut w = WriteDeadline::new(Trickle { n, every: Duration::from_millis(10), next: None }, Some(pace));
        let t = Instant::now();
        tokio::time::timeout(Duration::from_secs(5), w.write_all(&vec![0u8; 64 << 10]))
            .await.expect("a write must finish or time out").err().map(|e| {
                assert_eq!(e.kind(), io::ErrorKind::TimedOut);
                t.elapsed()
            })
    }

    #[tokio::test(start_paused = true)]
    async fn a_client_reading_below_the_minimum_rate_is_cut_off() {
        let cut = write_to(16).await.expect("1.6 KB/s is cut off");
        assert!(cut >= Duration::from_millis(300) && cut < Duration::from_secs(1), "{cut:?}");
        assert_eq!(write_to(512).await, None, "a client faster than the minimum is served");
    }
}
