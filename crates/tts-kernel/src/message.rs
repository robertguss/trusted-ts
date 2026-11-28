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
        (self.root as usize) < n
            && self.types.iter().all(|ty| match ty {
                Type::Array(e) => (*e as usize) < n,
                Type::Tuple(es) => es.iter().all(|&e| (e as usize) < n),
                Type::Object(o) => {
                    o.by_key.len() == o.fields.len()
                        && o.fields.iter().filter(|f| !f.optional).count() == o.required
                        && o.fields.iter().all(|f| (f.ty as usize) < n)
                        && o.by_key.windows(2).all(|w| w[0].0 < w[1].0)
                        && o.by_key
                            .iter()
                            .all(|&(k, i)| o.fields.get(i as usize).is_some_and(|f| f.key == k))
                }
                Type::Union(ms) => ms.iter().all(|m| {
                    let Some(t) = self.types.get(m.ty as usize) else {
                        return false;
                    };
                    !matches!(t, Type::Union(_))
                        && m.tags.windows(2).all(|w| w[0].field < w[1].field)
                        && match t {
                            Type::Object(o) => m
                                .tags
                                .iter()
                                .all(|tag| (tag.field as usize) < o.fields.len()),
                            _ => m.tags.is_empty(),
                        }
                }),
                _ => true,
            })
    }
}
