use std::collections::HashMap;
use std::rc::Rc;

pub const LENGTH: u32 = 0;
pub const SIZE: u32 = 1;
pub const NAME: u32 = 2;
pub const MESSAGE: u32 = 3;
const MAX_INDEX: u32 = 4_294_967_294;

pub fn as_index(n: f64) -> Option<u32> {
    let whole = n as u32;
    (f64::from(whole) == n && whole <= MAX_INDEX).then_some(whole)
}

pub fn key_index(units: &[u16]) -> Option<u32> {
    let digit = |unit: u16| char::from_u32(u32::from(unit)).and_then(|unit| unit.to_digit(10));
    if units.is_empty() || units.len() > 10 || (units[0] == u16::from(b'0') && units.len() > 1) {
        return None;
    }
    let mut value: u64 = 0;
    for &unit in units {
        value = value * 10 + u64::from(digit(unit)?);
    }
    u32::try_from(value)
        .ok()
        .filter(|&index| index <= MAX_INDEX)
}

#[derive(Clone)]
pub struct Names {
    ids: HashMap<Rc<[u16]>, u32>,
    list: Vec<(Rc<[u16]>, Option<u32>)>,
}

impl Default for Names {
    fn default() -> Names {
        let mut names = Names {
            ids: HashMap::new(),
            list: Vec::new(),
        };
        names.intern_str("length");
        names.intern_str("size");
        names.intern_str("name");
        names.intern_str("message");
        names
    }
}

impl Names {
    pub fn intern(&mut self, units: &[u16]) -> u32 {
        if let Some(&id) = self.ids.get(units) {
            return id;
        }
        let id = self.list.len() as u32;
        let held: Rc<[u16]> = units.into();
        self.list.push((held.clone(), key_index(units)));
        self.ids.insert(held, id);
        id
    }

    pub fn find(&self, units: &[u16]) -> Option<u32> {
        self.ids.get(units).copied()
    }

    pub fn intern_str(&mut self, name: &str) -> u32 {
        self.intern(&name.encode_utf16().collect::<Vec<u16>>())
    }

    pub fn units(&self, id: u32) -> &[u16] {
        &self.list[id as usize].0
    }

    pub fn index(&self, id: u32) -> Option<u32> {
        self.list[id as usize].1
    }

    pub fn count(&self) -> u32 {
        self.list.len() as u32
    }
}
