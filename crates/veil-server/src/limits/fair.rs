//! Round-robin fair concurrency pool (`FairPool<K>`) for multitenant background and I/O schedulers (`derive`, `search::index`, `query::graph`, `landing`, `pack_gc`).

use std::{
    collections::{HashMap, VecDeque},
    hash::Hash,
    sync::{Arc, Mutex},
};

use tokio::sync::oneshot;

struct Inner<K> {
    cap: usize,
    max_per_key: usize,
    running: usize,
    running_by: HashMap<K, usize>,
    /// Round-robin ring of keys that currently have waiting tasks.
    order: VecDeque<K>,
    /// Waiters per key: `(ticket_id, sender)`.
    waiters: HashMap<K, VecDeque<(u64, oneshot::Sender<()>)>>,
    next_id: u64,
}

impl<K: Eq + Hash + Clone> Inner<K> {
    fn can_run(&self, key: &K) -> bool {
        self.running < self.cap && self.running_by.get(key).copied().unwrap_or(0) < self.max_per_key
    }

    fn dispatch(&mut self) {
        let mut tries = self.order.len();
        while self.running < self.cap && tries > 0 {
            let Some(k) = self.order.pop_front() else { break };
            tries -= 1;
            let cur = self.running_by.get(&k).copied().unwrap_or(0);
            if cur >= self.max_per_key {
                self.order.push_back(k);
                continue;
            }
            let mut handed = false;
            let mut still_waiting = false;
            if let Some(q) = self.waiters.get_mut(&k) {
                while let Some((_, tx)) = q.pop_front() {
                    if tx.send(()).is_ok() {
                        handed = true;
                        break;
                    }
                }
                still_waiting = !q.is_empty();
                if !still_waiting {
                    self.waiters.remove(&k);
                }
            }
            if handed {
                self.running += 1;
                *self.running_by.entry(k.clone()).or_insert(0) += 1;
                if still_waiting {
                    self.order.push_back(k);
                }
                tries = self.order.len();
            }
        }
    }

    fn release(&mut self, key: &K) {
        self.running = self.running.saturating_sub(1);
        if let Some(n) = self.running_by.get_mut(key) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                self.running_by.remove(key);
            }
        }
        self.dispatch();
    }
}

/// A fair round-robin concurrency limiter keyed by `K` (typically `project_id` or `tenant_id`).
pub struct FairPool<K: Eq + Hash + Clone> {
    inner: Mutex<Inner<K>>,
}

/// An acquired slot in a [`FairPool`]; released automatically on drop.
pub struct FairPermit<K: Eq + Hash + Clone> {
    pool: Arc<FairPool<K>>,
    key: K,
}

impl<K: Eq + Hash + Clone> Drop for FairPermit<K> {
    fn drop(&mut self) {
        self.pool.inner.lock().unwrap().release(&self.key);
    }
}

struct WaitGuard<K: Eq + Hash + Clone> {
    pool: Arc<FairPool<K>>,
    key: K,
    id: u64,
    rx: Option<oneshot::Receiver<()>>,
}

impl<K: Eq + Hash + Clone> Drop for WaitGuard<K> {
    fn drop(&mut self) {
        let Some(mut rx) = self.rx.take() else { return };
        let mut g = self.pool.inner.lock().unwrap();
        let removed = if let Some(q) = g.waiters.get_mut(&self.key) {
            if let Some(pos) = q.iter().position(|(id, _)| *id == self.id) {
                q.remove(pos);
                if q.is_empty() {
                    g.waiters.remove(&self.key);
                    g.order.retain(|k| k != &self.key);
                }
                true
            } else {
                false
            }
        } else {
            false
        };
        drop(g);
        if !removed && rx.try_recv().is_ok() {
            self.pool.inner.lock().unwrap().release(&self.key);
        }
    }
}

impl<K: Eq + Hash + Clone> FairPool<K> {
    /// Create a pool with `cap` total slots and at most `max_per_key` slots held concurrently by any single key.
    pub fn new(cap: usize, max_per_key: usize) -> Arc<Self> {
        let cap = cap.max(1);
        let max_per_key = max_per_key.clamp(1, cap);
        Arc::new(FairPool {
            inner: Mutex::new(Inner {
                cap,
                max_per_key,
                running: 0,
                running_by: HashMap::new(),
                order: VecDeque::new(),
                waiters: HashMap::new(),
                next_id: 1,
            }),
        })
    }

    /// Acquire a slot for `key`, waiting fairly in round-robin order if full.
    pub async fn acquire(self: &Arc<Self>, key: K) -> FairPermit<K> {
        let maybe_wait = {
            let mut g = self.inner.lock().unwrap();
            let any_other_waiting = !g.order.is_empty();
            if !any_other_waiting && g.can_run(&key) {
                g.running += 1;
                *g.running_by.entry(key.clone()).or_insert(0) += 1;
                None
            } else {
                let (tx, rx) = oneshot::channel();
                let id = g.next_id;
                g.next_id += 1;
                let q = g.waiters.entry(key.clone()).or_default();
                let was_empty = q.is_empty();
                q.push_back((id, tx));
                if was_empty {
                    g.order.push_back(key.clone());
                }
                g.dispatch();
                Some((id, rx))
            }
        };

        if let Some((id, rx)) = maybe_wait {
            let mut guard = WaitGuard {
                pool: self.clone(),
                key: key.clone(),
                id,
                rx: Some(rx),
            };
            let _ = guard.rx.as_mut().expect("rx").await;
            guard.rx = None;
        }
        FairPermit { pool: self.clone(), key }
    }

    /// Try to acquire a slot immediately without waiting.
    pub fn try_acquire(self: &Arc<Self>, key: K) -> Option<FairPermit<K>> {
        let mut g = self.inner.lock().unwrap();
        if !g.can_run(&key) || g.waiters.contains_key(&key) {
            return None;
        }
        g.running += 1;
        *g.running_by.entry(key.clone()).or_insert(0) += 1;
        Some(FairPermit { pool: self.clone(), key })
    }

    /// Currently running slots (for tests and metrics).
    pub fn running(&self) -> usize {
        self.inner.lock().unwrap().running
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[tokio::test]
    async fn noisy_tenant_cannot_starve_innocent_tenant() {
        let pool = FairPool::<i64>::new(2, 1);

        let p1 = pool.acquire(1).await;
        let p2 = pool.acquire(2).await;

        let order = Arc::new(Mutex::new(Vec::new()));
        let mut noisy_tasks = Vec::new();
        for _ in 0..10 {
            let pool = pool.clone();
            let order = order.clone();
            noisy_tasks.push(tokio::spawn(async move {
                let _p = pool.acquire(1).await;
                order.lock().unwrap().push(1i64);
                tokio::time::sleep(Duration::from_millis(5)).await;
            }));
        }
        tokio::time::sleep(Duration::from_millis(10)).await;

        let t3 = {
            let pool = pool.clone();
            let order = order.clone();
            tokio::spawn(async move {
                let _p = pool.acquire(3).await;
                order.lock().unwrap().push(3i64);
            })
        };
        tokio::time::sleep(Duration::from_millis(10)).await;

        drop((p1, p2));
        t3.await.unwrap();
        let pos_of_3 = order.lock().unwrap().iter().position(|&k| k == 3).unwrap();
        assert!(pos_of_3 <= 1, "tenant 3 was starved behind tenant 1: {:?}", *order.lock().unwrap());

        for t in noisy_tasks {
            t.await.unwrap();
        }
        assert_eq!(pool.running(), 0);
    }

    async fn queued(pool: &Arc<FairPool<i64>>, key: i64) -> std::pin::Pin<Box<impl std::future::Future<Output = FairPermit<i64>> + '_>> {
        use std::future::{poll_fn, Future};
        let mut waiter = Box::pin(pool.acquire(key));
        poll_fn(|cx| {
            assert!(waiter.as_mut().poll(cx).is_pending());
            std::task::Poll::Ready(())
        }).await;
        waiter
    }

    #[tokio::test]
    async fn eligible_keys_alternate_on_one_slot() {
        let pool = FairPool::new(1, 1);
        let held = pool.acquire(0).await;
        let mut a = VecDeque::new();
        let mut b = VecDeque::new();
        for _ in 0..3 {
            a.push_back(queued(&pool, 1).await);
        }
        for _ in 0..3 {
            b.push_back(queued(&pool, 2).await);
        }
        drop(held);
        for _ in 0..3 {
            for q in [&mut a, &mut b] {
                let waiter = q.pop_front().unwrap();
                drop(tokio::time::timeout(Duration::from_secs(1), waiter).await.unwrap());
            }
        }
        assert_eq!(pool.running(), 0);
    }

    #[tokio::test]
    async fn cancelled_waiter_never_leaks_permits() {
        let pool = FairPool::new(1, 1);
        let held = pool.acquire(1).await;
        drop(queued(&pool, 2).await);
        assert!(pool.inner.lock().unwrap().order.is_empty());
        let waiter = queued(&pool, 2).await;
        drop(held);
        assert_eq!(pool.running(), 1, "a permit has been sent");
        drop(waiter);
        assert_eq!(pool.running(), 0);
        assert!(pool.try_acquire(3).is_some());
    }
}
