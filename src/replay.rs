//! Process-local duplicate filter shared by the sessions of one node.
use std::{
    collections::{HashSet, VecDeque},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
#[derive(Default)]
struct Window {
    entries: HashSet<[u8; 32]>,
    age: VecDeque<(Instant, [u8; 32])>,
}
#[derive(Default, Clone)]
pub struct Replay(Arc<Mutex<Window>>);
impl Replay {
    pub fn accept(&self, random: [u8; 32]) -> bool {
        let Ok(mut w) = self.0.lock() else {
            return false;
        };
        let now = Instant::now();
        while w
            .age
            .front()
            .is_some_and(|(t, _)| now.duration_since(*t) >= Duration::from_secs(300))
        {
            let (_, id) = w.age.pop_front().unwrap();
            w.entries.remove(&id);
        }
        if w.entries.contains(&random) {
            return false;
        }
        if w.age.len() >= 65536 {
            let (_, id) = w.age.pop_front().unwrap();
            w.entries.remove(&id);
        }
        w.entries.insert(random);
        w.age.push_back((now, random));
        true
    }
}
#[test]
fn concurrent_duplicate() {
    let cache = Replay::default();
    std::thread::scope(|scope| {
        let tasks: Vec<_> = (0..16)
            .map(|_| scope.spawn(|| cache.accept([7; 32])))
            .collect();
        assert_eq!(
            tasks
                .into_iter()
                .map(|t| t.join().unwrap() as usize)
                .sum::<usize>(),
            1
        );
    });
    assert!(cache.accept([8; 32]));
}
