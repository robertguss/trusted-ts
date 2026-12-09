use std::mem;

use super::encode::{Encoder, Limits, Progress};
use super::protocol::failure;
use crate::engine::copy::{Copier, forward};
use crate::engine::interp::Machine;
use tts_kernel::End;
use tts_kernel::region::Region;
use tts_kernel::value::{Tag, Value};

pub(super) struct Commit {
    pub(super) fresh: Region,
    copier: Copier,
    copied: bool,
    state: Value,
    reply: Value,
    id: f64,
    encoder: Encoder,
}

impl Commit {
    pub(super) fn begin(
        machine: &mut Machine,
        spare: Option<Region>,
        result: Value,
        id: f64,
        fuel: &mut i64,
    ) -> Result<Commit, End> {
        if result.tag() != Tag::Arr {
            return Err(End::Error);
        }
        let part = |at: usize| {
            if at < machine.region.array_len(result) {
                machine.region.item(result, at)
            } else {
                Value::UNDEFINED
            }
        };
        let (state, reply) = (part(0), part(1));
        let mut fresh = match spare {
            Some(region) => region,
            None => machine.region.twin().ok_or(End::Memory)?,
        };
        let state = forward(
            &mut machine.region,
            &mut fresh,
            &mut machine.meter,
            fuel,
            state,
        )?;
        Ok(Commit {
            fresh,
            copier: Copier::default(),
            copied: false,
            state,
            reply,
            id,
            encoder: Encoder::new(id),
        })
    }

    pub(super) fn step(
        &mut self,
        machine: &mut Machine,
        limits: &Limits,
        fuel: &mut i64,
    ) -> Result<Option<(Vec<u8>, bool)>, End> {
        if !self.copied {
            self.copied = self.copier.scan(
                &mut machine.region,
                &mut self.fresh,
                &mut machine.meter,
                fuel,
            )?;
            if !self.copied {
                return Ok(None);
            }
        }
        let regions = [&machine.region, &self.fresh];
        Ok(
            match self
                .encoder
                .step(regions, limits, self.reply, &mut machine.meter, fuel)?
            {
                Progress::Pending => None,
                Progress::Done => Some((mem::take(&mut self.encoder.line).into_bytes(), true)),
                Progress::TooLarge => Some((failure(Some(self.id), "too_large"), false)),
                Progress::BadReply => Some((failure(Some(self.id), "bad_reply"), false)),
            },
        )
    }

    pub(super) fn finish(self, machine: &mut Machine) -> (Value, Region) {
        machine
            .meter
            .refund(self.encoder.held() + machine.region.heap_bytes());
        (self.state, mem::replace(&mut machine.region, self.fresh))
    }
}
