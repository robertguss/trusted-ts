use std::collections::VecDeque;

use tts_kernel::Meter;
use tts_kernel::image::Image;

const SLOT: usize = 64;

pub struct Message {
    pub id: f64,
    pub image: Image,
}

#[derive(Default)]
pub struct Mailbox {
    queue: VecDeque<Message>,
    resume: Option<(usize, Message)>,
}

impl Mailbox {
    pub fn len(&self) -> usize {
        self.queue.len() + usize::from(self.resume.is_some())
    }

    pub fn put(&mut self, meter: &mut Meter, limit: usize, message: Message) -> bool {
        if self.queue.len() >= limit || meter.charge(message.image.bytes() + SLOT).is_err() {
            return false;
        }
        self.queue.push_back(message);
        true
    }

    pub fn push_resume(&mut self, meter: &mut Meter, message: Message) -> bool {
        if self.resume.is_some() || meter.charge(message.image.bytes() + SLOT).is_err() {
            return false;
        }
        self.resume = Some((self.queue.len(), message));
        true
    }

    pub fn front(&self, suspended: bool) -> Option<&Message> {
        if let Some((_, message)) = &self.resume {
            return Some(message);
        }
        if suspended {
            return None;
        }
        self.queue.front()
    }

    pub fn take(&mut self, suspended: bool, meter: &mut Meter) -> Option<Message> {
        self.front(suspended)?;
        let message = if let Some((_, message)) = self.resume.take() {
            message
        } else {
            self.queue.pop_front()?
        };
        meter.refund(message.image.bytes() + SLOT);
        Some(message)
    }

    pub fn ids(&self, checking: bool) -> impl Iterator<Item = f64> {
        let before_resume = if checking && self.resume.is_some() {
            0
        } else {
            self.resume
                .as_ref()
                .map_or(self.queue.len(), |(before, _)| *before)
        };
        self.queue
            .iter()
            .take(before_resume)
            .chain(self.resume.iter().map(|(_, message)| message))
            .chain(self.queue.iter().skip(before_resume))
            .map(|message| message.id)
    }
}
