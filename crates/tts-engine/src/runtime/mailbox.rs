use std::collections::VecDeque;

use tts_kernel::Meter;
use tts_kernel::image::Image;

const SLOT: usize = 64;

pub struct Message {
    pub id: f64,
    pub image: Image,
    pub is_answer: bool,
}

#[derive(Default)]
pub struct Mailbox {
    queue: VecDeque<Message>,
    answers: usize,
}

impl Mailbox {
    pub fn len(&self) -> usize {
        self.queue.len()
    }

    pub fn put(&mut self, meter: &mut Meter, limit: usize, message: Message) -> bool {
        let full = if message.is_answer {
            self.answers >= limit.max(1)
        } else {
            self.queue.len() - self.answers >= limit
        };
        if full || meter.charge(message.image.bytes() + SLOT).is_err() {
            return false;
        }
        self.answers += usize::from(message.is_answer);
        self.queue.push_back(message);
        true
    }

    pub fn front(&self, suspended: bool) -> Option<&Message> {
        if suspended {
            self.queue.iter().find(|m| m.is_answer)
        } else {
            self.queue.front()
        }
    }

    pub fn take(&mut self, suspended: bool, meter: &mut Meter) -> Option<Message> {
        let message = if suspended {
            self.queue
                .remove(self.queue.iter().position(|m| m.is_answer)?)?
        } else {
            self.queue.pop_front()?
        };
        self.answers -= usize::from(message.is_answer);
        meter.refund(message.image.bytes() + SLOT);
        Some(message)
    }

    pub fn ids(&self, checking: bool, suspended: bool) -> impl Iterator<Item = f64> {
        let checked = (checking && suspended)
            .then(|| self.queue.iter().position(|m| m.is_answer))
            .flatten();
        let rest = self
            .queue
            .iter()
            .enumerate()
            .filter_map(move |(i, m)| (Some(i) != checked).then_some(m));
        checked
            .and_then(|i| self.queue.get(i))
            .into_iter()
            .chain(rest)
            .map(|m| m.id)
    }
}
