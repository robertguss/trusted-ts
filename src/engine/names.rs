use std::collections::HashMap;

use super::number;

pub const LENGTH: u32 = 0;

pub struct Names {
    ids: HashMap<Box<[u16]>, u32>,
    list: Vec<(Box<[u16]>, Option<u32>)>,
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
        self.list.push((units.into(), number::key_index(units)));
        self.ids.insert(units.into(), id);
        id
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
