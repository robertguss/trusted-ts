#[derive(Clone, Debug, PartialEq)]
pub enum Literal {
    Number(f64),
    Text(Box<[u16]>),
    Bool(bool),
    Null,
}

#[derive(Clone, Debug)]
pub struct Field {
    pub key: u32,
    pub optional: bool,
    pub ty: u32,
}

#[derive(Clone, Debug)]
pub struct Object {
    pub fields: Box<[Field]>,
    pub by_key: Box<[(u32, u32)]>,
    pub required: usize,
}

impl Object {
    pub fn find(&self, key: u64) -> Option<usize> {
        let key = u32::try_from(key).ok()?;
        let at = self.by_key.binary_search_by_key(&key, |&(k, _)| k).ok()?;
        Some(self.by_key[at].1 as usize)
    }
}

#[derive(Clone, Debug)]
pub struct TagKey {
    pub field: u32,
    pub values: Box<[Literal]>,
}

#[derive(Clone, Debug)]
pub struct Member {
    pub ty: u32,
    pub tags: Box<[TagKey]>,
}

impl Member {
    pub fn tag(&self, field: usize) -> Option<&[Literal]> {
        let field = field as u32;
        let at = self
            .tags
            .binary_search_by_key(&field, |tag| tag.field)
            .ok()?;
        Some(&self.tags[at].values)
    }
}

#[derive(Clone, Debug)]
pub enum Type {
    Number,
    String,
    Boolean,
    Null,
    Undefined,
    Literal(Literal),
    Array(u32),
    Tuple(Box<[u32]>),
    Object(Object),
    Union(Box<[Member]>),
}

#[derive(Clone)]
pub struct MessageType {
    pub root: u32,
    pub types: Vec<Type>,
}

impl Default for MessageType {
    fn default() -> MessageType {
        MessageType {
            root: 0,
            types: vec![Type::Undefined],
        }
    }
}

#[cfg_attr(verus_keep_ghost, verifier::external)]
impl MessageType {
    pub fn is_well_formed(&self) -> bool {
        let n = self.types.len();
        if (self.root as usize) >= n {
            return false;
        }
        for ty in &self.types {
            match ty {
                Type::Number
                | Type::String
                | Type::Boolean
                | Type::Null
                | Type::Undefined
                | Type::Literal(_) => {}
                Type::Array(elem) => {
                    if (*elem as usize) >= n {
                        return false;
                    }
                }
                Type::Tuple(elems) => {
                    if elems.iter().any(|&e| (e as usize) >= n) {
                        return false;
                    }
                }
                Type::Object(obj) => {
                    if obj.by_key.len() != obj.fields.len() {
                        return false;
                    }
                    let req = obj.fields.iter().filter(|f| !f.optional).count();
                    if req != obj.required {
                        return false;
                    }
                    if obj.fields.iter().any(|f| (f.ty as usize) >= n) {
                        return false;
                    }
                    if obj.by_key.windows(2).any(|w| w[0].0 >= w[1].0) {
                        return false;
                    }
                    for &(key, idx) in obj.by_key.iter() {
                        let Some(field) = obj.fields.get(idx as usize) else {
                            return false;
                        };
                        if field.key != key {
                            return false;
                        }
                    }
                }
                Type::Union(members) => {
                    for member in members.iter() {
                        let Some(target) = self.types.get(member.ty as usize) else {
                            return false;
                        };
                        if matches!(target, Type::Union(_)) {
                            return false;
                        }
                        if member.tags.windows(2).any(|w| w[0].field >= w[1].field) {
                            return false;
                        }
                        if let Type::Object(obj) = target {
                            if member
                                .tags
                                .iter()
                                .any(|t| (t.field as usize) >= obj.fields.len())
                            {
                                return false;
                            }
                        } else if !member.tags.is_empty() {
                            return false;
                        }
                    }
                }
            }
        }
        true
    }
}
