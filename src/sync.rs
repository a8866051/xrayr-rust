//! One panel writer per node. Connections share only the published directory.
use crate::{
    accounting::{Directory, Ledger},
    config::Api,
    panel::{Client, Result},
};
use std::{
    sync::mpsc::{Receiver, RecvTimeoutError},
    time::Duration,
};
pub struct PanelSync<'a> {
    client: Client<'a>,
    ledger: Ledger,
}
impl<'a> PanelSync<'a> {
    pub fn start(api: &'a Api) -> Result<Self> {
        let mut client = Client::new(api);
        let mut ledger = Ledger::default();
        client.refresh()?;
        ledger.apply(&client.users)?;
        Ok(Self { client, ledger })
    }
    pub fn directory(&self) -> Directory {
        self.ledger.directory()
    }
    pub fn tick(&mut self) -> Result<(usize, usize)> {
        // A report failure must not postpone revocations.
        let report = self.ledger.flush(&mut self.client);
        let delta = self.client.refresh()?;
        if delta != (0, 0) {
            self.ledger.apply(&self.client.users)?;
        }
        report.map(|_| delta)
    }
    pub fn run(&mut self, period: Duration, stop: Receiver<()>) -> Result<()> {
        if period.is_zero() {
            return Err("zero update interval");
        }
        while let Err(RecvTimeoutError::Timeout) = stop.recv_timeout(period) {
            if let Err(err) = self.tick() {
                eprintln!("panel sync failed: {err}");
            }
        }
        self.ledger.flush(&mut self.client)
    }
}
