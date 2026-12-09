use std::collections::HashMap;

use tts_kernel::image::Image;
use tts_kernel::message::{Literal, MessageType, Type, refused_property};
use tts_kernel::names::Names;
use tts_kernel::value::{Tag, Value};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Segment {
    Key(u32),
    Index(usize),
}

pub(super) enum Outcome {
    Pending,
    Fits,
    Misfit(Vec<Segment>),
}

enum Work {
    Enter,
    Union {
        member: usize,
        entry: usize,
        required: usize,
    },
    ObjectScan {
        entry: usize,
        present: Option<HashMap<u32, Value>>,
    },
    ObjectWalk {
        field: usize,
        present: Option<HashMap<u32, Value>>,
    },
    Rest {
        index: usize,
    },
    Map {
        index: usize,
    },
    Array {
        index: usize,
    },
    Tuple {
        index: usize,
    },
}

struct Frame {
    ty: u32,
    value: Value,
    step: Option<Segment>,
    hidden: bool,
    work: Work,
}

pub(super) struct Check {
    stack: Vec<Frame>,
}

fn fits_literal(image: &Image, value: Value, literal: &Literal, fuel: &mut i64) -> bool {
    match literal {
        Literal::Null => value == Value::NULL,
        Literal::Bool(true) => value == Value::TRUE,
        Literal::Bool(false) => value == Value::FALSE,
        Literal::Number(n) => value.as_number().is_some_and(|v| v == *n),
        Literal::Text(units) => {
            if value.tag() != Tag::Str {
                return false;
            }
            let actual = image.units(value);
            if actual.len() != units.len() {
                return false;
            }
            *fuel -= (units.len() / 64) as i64;
            actual == units.as_ref()
        }
    }
}

fn find_in_image(image: &Image, object: Value, key: u32) -> Option<Value> {
    let target = u64::from(key);
    for entry in 0..image.object_len(object) {
        let (k, v) = image.object_entry(object, entry);
        if k == target {
            return Some(v);
        }
    }
    None
}

impl Check {
    pub(super) fn new(message: &MessageType, image: &Image) -> Check {
        Check {
            stack: vec![Frame {
                ty: message.root,
                value: image.root(),
                step: None,
                hidden: false,
                work: Work::Enter,
            }],
        }
    }

    fn place(&self, extra: Option<Segment>) -> Vec<Segment> {
        let mut segments = Vec::new();
        for frame in &self.stack {
            if frame.hidden {
                return segments;
            }
            segments.extend(frame.step);
        }
        segments.extend(extra);
        segments
    }

    pub(super) fn step(
        &mut self,
        message: &MessageType,
        image: &Image,
        names: &Names,
        fuel: &mut i64,
    ) -> Outcome {
        while *fuel > 0 {
            let Some(frame) = self.stack.last_mut() else {
                return Outcome::Fits;
            };
            let ty = &message.types[frame.ty as usize];
            let value = frame.value;
            match &mut frame.work {
                Work::Enter => {
                    *fuel -= 1;
                    match ty {
                        Type::Union(_) => {
                            frame.work = Work::Union {
                                member: 0,
                                entry: 0,
                                required: 0,
                            };
                        }
                        Type::Number => {
                            if value.tag() == Tag::Number {
                                self.stack.pop();
                            } else {
                                return Outcome::Misfit(self.place(None));
                            }
                        }
                        Type::String => {
                            if value.tag() == Tag::Str {
                                self.stack.pop();
                            } else {
                                return Outcome::Misfit(self.place(None));
                            }
                        }
                        Type::Boolean => {
                            if matches!(value.tag(), Tag::True | Tag::False) {
                                self.stack.pop();
                            } else {
                                return Outcome::Misfit(self.place(None));
                            }
                        }
                        Type::Null => {
                            if value == Value::NULL {
                                self.stack.pop();
                            } else {
                                return Outcome::Misfit(self.place(None));
                            }
                        }
                        Type::Undefined => {
                            if value == Value::UNDEFINED {
                                self.stack.pop();
                            } else {
                                return Outcome::Misfit(self.place(None));
                            }
                        }
                        Type::Map(_) => {
                            if value.tag() != Tag::Map {
                                return Outcome::Misfit(self.place(None));
                            }
                            frame.work = Work::Map { index: 0 };
                        }
                        Type::Set => {
                            if value.tag() != Tag::Set {
                                return Outcome::Misfit(self.place(None));
                            }
                            self.stack.pop();
                        }
                        Type::Literal(literal) => {
                            if fits_literal(image, value, literal, fuel) {
                                self.stack.pop();
                            } else {
                                return Outcome::Misfit(self.place(None));
                            }
                        }
                        Type::Array(_) => {
                            if value.tag() != Tag::Arr {
                                return Outcome::Misfit(self.place(None));
                            }
                            frame.work = Work::Array { index: 0 };
                        }
                        Type::Tuple(elements) => {
                            if value.tag() != Tag::Arr || image.array_len(value) != elements.len() {
                                return Outcome::Misfit(self.place(None));
                            }
                            frame.work = Work::Tuple { index: 0 };
                        }
                        Type::Object(object) => {
                            if value.tag() != Tag::Obj
                                || (object.rest.is_none()
                                    && image.object_len(value) > object.fields.len())
                            {
                                return Outcome::Misfit(self.place(None));
                            }
                            let len = image.object_len(value);
                            let present = (len > 8).then(|| HashMap::with_capacity(len));
                            frame.work = Work::ObjectScan { entry: 0, present };
                        }
                    }
                }
                Work::Union {
                    member,
                    entry,
                    required,
                } => {
                    let Type::Union(members) = ty else {
                        unreachable!()
                    };
                    if *member >= members.len() {
                        return Outcome::Misfit(self.place(None));
                    }
                    *fuel -= 1;
                    let candidate = &members[*member];
                    match &message.types[candidate.ty as usize] {
                        Type::Number => {
                            if value.tag() == Tag::Number {
                                self.stack.pop();
                            } else {
                                *member += 1;
                            }
                        }
                        Type::String => {
                            if value.tag() == Tag::Str {
                                self.stack.pop();
                            } else {
                                *member += 1;
                            }
                        }
                        Type::Boolean => {
                            if matches!(value.tag(), Tag::True | Tag::False) {
                                self.stack.pop();
                            } else {
                                *member += 1;
                            }
                        }
                        Type::Null => {
                            if value == Value::NULL {
                                self.stack.pop();
                            } else {
                                *member += 1;
                            }
                        }
                        Type::Undefined | Type::Set => {
                            let expected =
                                if matches!(message.types[candidate.ty as usize], Type::Set) {
                                    Tag::Set
                                } else {
                                    Tag::Undefined
                                };
                            if value.tag() == expected {
                                self.stack.pop();
                            } else {
                                *member += 1;
                            }
                        }
                        Type::Map(_) => {
                            if value.tag() == Tag::Map {
                                frame.ty = candidate.ty;
                                frame.work = Work::Map { index: 0 };
                            } else {
                                *member += 1;
                            }
                        }
                        Type::Literal(literal) => {
                            if fits_literal(image, value, literal, fuel) {
                                self.stack.pop();
                            } else {
                                *member += 1;
                            }
                        }
                        Type::Array(_) => {
                            if value.tag() == Tag::Arr {
                                frame.ty = candidate.ty;
                                frame.work = Work::Array { index: 0 };
                            } else {
                                *member += 1;
                            }
                        }
                        Type::Tuple(elements) => {
                            if value.tag() == Tag::Arr && image.array_len(value) == elements.len() {
                                frame.ty = candidate.ty;
                                frame.work = Work::Tuple { index: 0 };
                            } else {
                                *member += 1;
                            }
                        }
                        Type::Object(object) => {
                            if value.tag() != Tag::Obj {
                                *member += 1;
                                continue;
                            }
                            let len = image.object_len(value);
                            if len < object.required
                                || (object.rest.is_none() && len > object.fields.len())
                            {
                                *member += 1;
                                continue;
                            }
                            if *entry < len {
                                let (key, val) = image.object_entry(value, *entry);
                                let field = object.find(key);
                                let key_fits = if object.rest.is_some() {
                                    !refused_property(
                                        super::json::entry_name(image, names, key).iter().copied(),
                                    )
                                } else {
                                    field.is_some()
                                };
                                let tag_fits = field.is_none_or(|idx| {
                                    candidate.tag(idx).is_none_or(|allowed| {
                                        allowed
                                            .iter()
                                            .any(|lit| fits_literal(image, val, lit, fuel))
                                    })
                                });
                                if !key_fits || !tag_fits {
                                    *member += 1;
                                    *entry = 0;
                                    *required = 0;
                                    continue;
                                }
                                if field.is_some_and(|idx| !object.fields[idx].optional) {
                                    *required += 1;
                                }
                                *entry += 1;
                            }
                            if *entry == len {
                                if *required == object.required {
                                    frame.ty = candidate.ty;
                                    let present = (len > 8).then(|| HashMap::with_capacity(len));
                                    frame.work = Work::ObjectScan { entry: 0, present };
                                } else {
                                    *member += 1;
                                    *entry = 0;
                                    *required = 0;
                                }
                            }
                        }
                        Type::Union(_) => unreachable!(),
                    }
                }
                Work::ObjectScan { entry, present } => {
                    let Type::Object(object) = ty else {
                        unreachable!()
                    };
                    let len = image.object_len(value);
                    if *entry < len {
                        *fuel -= 1;
                        let (key, val) = image.object_entry(value, *entry);
                        let field = object.find(key);
                        let key_fits = if object.rest.is_some() {
                            !refused_property(
                                super::json::entry_name(image, names, key).iter().copied(),
                            )
                        } else {
                            field.is_some()
                        };
                        if !key_fits {
                            return Outcome::Misfit(self.place(None));
                        }
                        if let (Some(map), Some(field_idx)) = (present, field) {
                            map.insert(field_idx as u32, val);
                        }
                        *entry += 1;
                    } else {
                        let present = present.take();
                        frame.work = Work::ObjectWalk { field: 0, present };
                    }
                }
                Work::ObjectWalk { field, present } => {
                    let Type::Object(object) = ty else {
                        unreachable!()
                    };
                    if *field >= object.fields.len() {
                        if object.rest.is_some() {
                            frame.work = Work::Rest { index: 0 };
                        } else {
                            self.stack.pop();
                        }
                        continue;
                    }
                    *fuel -= 1;
                    let field_idx = *field;
                    *field += 1;
                    let spec = &object.fields[field_idx];
                    let found = match present {
                        Some(map) => map.get(&(field_idx as u32)).copied(),
                        None => find_in_image(image, value, spec.key),
                    };
                    match found {
                        Some(child) => {
                            self.stack.push(Frame {
                                ty: spec.ty,
                                value: child,
                                step: Some(Segment::Key(spec.key)),
                                hidden: false,
                                work: Work::Enter,
                            });
                        }
                        None if !spec.optional => {
                            return Outcome::Misfit(self.place(Some(Segment::Key(spec.key))));
                        }
                        None => {}
                    }
                }
                Work::Rest { index } => {
                    let Type::Object(object) = ty else {
                        unreachable!()
                    };
                    if *index == image.object_len(value) {
                        self.stack.pop();
                        continue;
                    }
                    *fuel -= 1;
                    let (key, child) = image.object_entry(value, *index);
                    *index += 1;
                    if object.find(key).is_none()
                        && let Some(rest) = object.rest
                    {
                        self.stack.push(Frame {
                            ty: rest,
                            value: child,
                            step: None,
                            hidden: true,
                            work: Work::Enter,
                        });
                    }
                }
                Work::Map { index } => {
                    let Type::Map(element) = *ty else {
                        unreachable!()
                    };
                    if *index == image.map_len(value) {
                        self.stack.pop();
                        continue;
                    }
                    *fuel -= 1;
                    let (_, child) = image.map_entry(value, *index);
                    *index += 1;
                    self.stack.push(Frame {
                        ty: element,
                        value: child,
                        step: None,
                        hidden: true,
                        work: Work::Enter,
                    });
                }
                Work::Array { index } => {
                    let Type::Array(elem_ty) = *ty else {
                        unreachable!()
                    };
                    let len = image.array_len(value);
                    if *index >= len {
                        self.stack.pop();
                        continue;
                    }
                    *fuel -= 1;
                    let at = *index;
                    *index += 1;
                    let child = image.array_item(value, at);
                    self.stack.push(Frame {
                        ty: elem_ty,
                        value: child,
                        step: Some(Segment::Index(at)),
                        hidden: false,
                        work: Work::Enter,
                    });
                }
                Work::Tuple { index } => {
                    let Type::Tuple(elements) = ty else {
                        unreachable!()
                    };
                    if *index >= elements.len() {
                        self.stack.pop();
                        continue;
                    }
                    *fuel -= 1;
                    let at = *index;
                    *index += 1;
                    let elem_ty = elements[at];
                    let child = image.array_item(value, at);
                    self.stack.push(Frame {
                        ty: elem_ty,
                        value: child,
                        step: Some(Segment::Index(at)),
                        hidden: false,
                        work: Work::Enter,
                    });
                }
            }
        }
        if self.stack.is_empty() {
            Outcome::Fits
        } else {
            Outcome::Pending
        }
    }
}
