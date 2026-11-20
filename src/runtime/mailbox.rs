use std::collections::VecDeque;

use crate::engine::Meter;
use crate::engine::image::Image;

const SLOT: usize = 64;

pub struct Message {
    pub id: f64,
    pub image: Image,
}

#[derive(Default)]
pub struct Mailbox {
    queue: VecDeque<Message>,
}

impl Mailbox {
    pub fn len(&self) -> usize {
        self.queue.len()
    }

    pub fn put(&mut self, meter: &mut Meter, limit: usize, message: Message) -> bool {
        if self.queue.len() >= limit || meter.charge(message.image.bytes() + SLOT).is_err() {
            return false;
        }
        self.queue.push_back(message);
        true
    }

    pub fn front(&self) -> Option<&Message> {
        self.queue.front()
    }

    pub fn take(&mut self, meter: &mut Meter) -> Option<Message> {
        let message = self.queue.pop_front()?;
        meter.refund(message.image.bytes() + SLOT);
        Some(message)
    }

    pub fn ids(&self) -> impl Iterator<Item = f64> {
        self.queue.iter().map(|message| message.id)
    }
}
