
use std::{
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed},
        Arc,
    },
    time::{Duration, Instant},
};

use veil_core::Identity;
use veil_server::limits::Settings;

use crate::support::*;

fn signed_up(api: &Api) -> String {
    api.login(&Identity::generate("limits"), Some(&unique("lim"))).expect("signs up")
}

fn project(api: &Api, token: &str) -> String {
    let name = unique("lim");
    let r = api.post(Some(token), &format!("/v1/projects/{name}"), b"", false);
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    name
}

fn tips(p: &str) -> String {
    format!("/v1/projects/{p}/tips")
}

fn p99(mut v: Vec<Duration>) -> Duration {
    v.sort();
    v[(v.len() * 99 / 100).min(v.len() - 1)]
}

fn challenge(api: &Api) -> Reply {
    api.post_json(None, "/v1/auth/challenge", &serde_json::json!({"key": Identity::generate("x").verifying_hex()}))
}

#[test]
fn a_client_within_its_limits_is_never_refused() {
    let hub = TestHub::start_with_limits(Settings::default());
    let api = hub.api();
    let token = signed_up(&api);
    let p = project(&api, &token);
    for i in 0..55 {
        let r = api.get(Some(&token), &tips(&p));
        assert_eq!(r.status, 200, "request {i} of the burst: {}", String::from_utf8_lossy(&r.body));
    }
    let t = Instant::now();
    for i in 0..120u32 {
        if let Some(d) = (Duration::from_millis(25) * i).checked_sub(t.elapsed()) {
            std::thread::sleep(d);
        }
        let r = api.get(Some(&token), &tips(&p));
        assert_eq!(r.status, 200, "request {i} at 40/s: {}", String::from_utf8_lossy(&r.body));
    }
    std::thread::sleep(Duration::from_millis(1500));
    for i in 0..15 {
        let r = challenge(&api);
        assert_eq!(r.status, 200, "anonymous request {i} of the burst: {}", String::from_utf8_lossy(&r.body));
    }
    let t = Instant::now();
    for i in 0..30u32 {
        if let Some(d) = (Duration::from_millis(100) * i).checked_sub(t.elapsed()) {
            std::thread::sleep(d);
        }
        let r = challenge(&api);
        assert_eq!(r.status, 200, "anonymous request {i} at 10/s: {}", String::from_utf8_lossy(&r.body));
    }
}

#[test]
fn past_its_limits_a_client_is_refused_and_told_when_naming_nothing() {
    let device = veil_server::limits::bucket::Rate { per_second: 5, per_hour: 10 };
    let hub = TestHub::start_with_limits(Settings { device, ..Settings::default() });
    let api = hub.api();
    let (a, b) = (signed_up(&api), signed_up(&api));
    let (pa, pb) = (project(&api, &a), project(&api, &b));
    let mut refused = None;
    for _ in 0..20 {
        let r = api.get(Some(&a), &tips(&pa));
        if r.status == 429 {
            refused = Some(r);
            break;
        }
        assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    }
    let r = refused.expect("a device past its burst is refused");
    let shape = |r: &Reply| {
        assert_eq!(r.status, 429, "{}", String::from_utf8_lossy(&r.body));
        let mut v = r.json();
        let wait = v["retry_after_ms"].as_u64().expect("retry_after_ms");
        assert!((1..=360_000).contains(&wait), "{wait}: within the hour's refill of one");
        v.as_object_mut().unwrap().remove("retry_after_ms");
        v
    };
    let own = shape(&r);
    assert_eq!(own["code"], "rate_limited");
    assert_eq!(own.as_object().unwrap().len(), 2, "{own}");
    let hidden = shape(&api.get(Some(&a), &tips(&pb)));
    let nobody = shape(&api.get(Some(&a), &tips(&unique("nobody"))));
    assert_eq!(own, hidden, "a hidden project's refusal is the caller's own");
    assert_eq!(own, nobody);
    let text = own.to_string();
    assert!(!text.contains(&pa) && !text.contains(&pb), "{text}");
    let r = api.get(Some(&b), &tips(&pb));
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));

    let t = Instant::now();
    let mut unauthorized = 0;
    let mut limited = 0;
    for i in 0..100 {
        let fake = hex::encode(veil_core::crypto::random_bytes::<32>());
        let r = api.get(Some(&fake), &tips(&pa));
        if i == 0 {
            assert_eq!(r.status, 401, "the first invalid token must reach authentication");
        }
        match r.status {
            401 => unauthorized += 1,
            429 => limited += 1,
            s => panic!("{s}: {}", String::from_utf8_lossy(&r.body)),
        }
    }
    let most = 20 + (20.0 * t.elapsed().as_secs_f64()).ceil() as usize;
    assert!(limited > 0 && unauthorized <= most, "{unauthorized} unauthorized replies (at most {most}), {limited} refused");
    assert!((0..50).any(|_| challenge(&api).status == 429));
    assert_eq!(api.get(Some(&b), &tips(&pb)).status, 200);
}

#[test]
fn a_flooded_project_does_not_starve_a_quiet_one() {
    let hub = TestHub::start();
    let api = hub.api();
    let (flooder, quiet) = (signed_up(&api), signed_up(&api));
    let (pa, pb) = (project(&api, &flooder), project(&api, &quiet));
    let groups = |p: &str| format!("/v1/projects/{p}/groups");
    let measure = |n: usize| -> Vec<Duration> {
        (0..n)
            .map(|_| {
                let t = Instant::now();
                let r = api.get(Some(&quiet), &groups(&pb));
                assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
                t.elapsed()
            })
            .collect()
    };
    let base = p99(measure(200));
    let server = hub.hub();
    let stop = Arc::new(AtomicBool::new(false));
    let (served, busy) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let floods: Vec<_> = (0..64)
        .map(|_| {
            let (api, stop, served, busy, flooder, path) = (hub.api(), stop.clone(), served.clone(), busy.clone(), flooder.clone(), groups(&pa));
            std::thread::spawn(move || {
                while !stop.load(Relaxed) {
                    let r = api.get(Some(&flooder), &path);
                    match r.status {
                        200 => served.fetch_add(1, Relaxed),
                        503 => busy.fetch_add(1, Relaxed),
                        s => panic!("{s}: {}", String::from_utf8_lossy(&r.body)),
                    };
                }
            })
        })
        .collect();
    let most = Arc::new(AtomicUsize::new(0));
    let sampler = {
        let (stop, most, server, pa) = (stop.clone(), most.clone(), server.clone(), pa.clone());
        std::thread::spawn(move || {
            while !stop.load(Relaxed) {
                most.fetch_max(server.limits.load(Some(&pa)).0, Relaxed);
                std::thread::sleep(Duration::from_millis(2));
            }
        })
    };
    std::thread::sleep(Duration::from_secs(1));
    let flooded = p99(measure(300));
    stop.store(true, Relaxed);
    for t in floods {
        t.join().unwrap();
    }
    sampler.join().unwrap();
    let (served, busy, most) = (served.load(Relaxed), busy.load(Relaxed), most.load(Relaxed));
    eprintln!("quiet project's p99: {base:?} alone, {flooded:?} beside the flood ({served} served, {busy} busy, at most {most} of A's running)");
    assert!(served > 0, "the flood was served too");
    assert!(most > 0, "the sampler never observed the flooded project");
    assert!(most <= 12, "A ran {most} requests at once: more than three quarters of the 16 connections");
    assert!(flooded <= (base * 20).max(Duration::from_millis(300)), "the quiet project's p99 went from {base:?} to {flooded:?}");
}

