use std::collections::HashMap;
use std::rc::Rc;

use super::number;

pub const LENGTH: u32 = 0;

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
        self.list.push((held.clone(), number::key_index(units)));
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
}
