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
        self.run_with(period, stop, |_| {})
    }
    pub fn run_with(
        &mut self,
        period: Duration,
        stop: Receiver<()>,
        mut update: impl FnMut(&Client<'_>),
    ) -> Result<()> {
        if period.is_zero() {
            return Err("zero update interval");
        }
        while let Err(RecvTimeoutError::Timeout) = stop.recv_timeout(period) {
            update(&self.client);
            if let Err(err) = self.tick() {
                self.client.log(format_args!("Panel sync failed: {err}"));
            }
        }
        let reports = self.ledger.flush(&mut self.client);
        reports.and(self.ledger.directory().1.flush(&self.client))
    }
}
