use super::ty::*;

fn optional(ty: TyId) -> Field {
    Field {
        optional: true,
        ..Field::required(ty)
    }
}

fn sig(required: &[TyId], optional_args: &[TyId], ret: TyId) -> FuncSig {
    FuncSig {
        params: required
            .iter()
            .copied()
            .map(Field::required)
            .chain(optional_args.iter().copied().map(optional))
            .collect(),
        ret,
        rest: None,
    }
}

fn variadic(ty: TyId, ret: TyId) -> FuncSig {
    FuncSig {
        rest: Some(ty),
        ..sig(&[], &[], ret)
    }
}

pub(super) fn global(types: &mut Types, name: &str) -> Option<TyId> {
    let namespace = match name {
        "Math" => "Math",
        "Object" => "Object",
        "Array" => "Array",
        "Promise" => "Promise",
        "JSON" => "JSON",
        "Number" => "Number",
        "String" => "String",
        "Boolean" => "Boolean",
        "Map" => "Map",
        "Set" => "Set",
        "RegExp" => "RegExp",
        "Error" | "TypeError" | "RangeError" | "ReferenceError" | "SyntaxError" | "URIError"
        | "EvalError" => "Error",
        "undefined" => return Some(UNDEFINED),
        "NaN" | "Infinity" => return Some(NUMBER),
        "parseInt" => return Some(types.add(Ty::Func(sig(&[STRING], &[NUMBER], NUMBER)))),
        "parseFloat" => return Some(types.add(Ty::Func(sig(&[STRING], &[], NUMBER)))),
        "isNaN" | "isFinite" => return Some(types.add(Ty::Func(sig(&[NUMBER], &[], BOOLEAN)))),
        "encodeURIComponent" | "decodeURIComponent" | "btoa" | "atob" => {
            return Some(types.add(Ty::Func(sig(&[STRING], &[], STRING))));
        }
        _ => return None,
    };
    Some(types.add(Ty::Namespace(namespace)))
}

pub(super) fn callable_namespace(types: &mut Types, name: &str) -> Option<FuncSig> {
    Some(match name {
        "Number" => sig(&[], &[UNKNOWN], NUMBER),
        "String" => sig(&[], &[UNKNOWN], STRING),
        "Boolean" => sig(&[], &[UNKNOWN], BOOLEAN),
        "Error" => sig(&[], &[STRING], ERROR),
        "RegExp" => {
            let pattern = types.union([STRING, REGEXP]);
            sig(&[], &[pattern, STRING], REGEXP)
        }
        _ => return None,
    })
}

pub(super) fn property(types: &mut Types, receiver: TyId, key: &str) -> Option<Field> {
    let ty = match types.get(types.base(receiver)) {
        Ty::Object(object) => return object.fields.get(key).copied(),
        Ty::Array(..)
        | Ty::Tuple(..)
        | Ty::RegExpMatchArray
        | Ty::String
        | Ty::StringLit(_)
        | Ty::Template(_)
            if key == "length" =>
        {
            NUMBER
        }
        Ty::Map(..) | Ty::Set(..) if key == "size" => NUMBER,
        Ty::RegExpMatchArray if key == "index" => return Some(optional(NUMBER)),
        Ty::RegExpMatchArray if key == "input" => return Some(optional(STRING)),
        Ty::Error if matches!(key, "message" | "name") => STRING,
        Ty::Error if key == "stack" => return Some(optional(STRING)),
        Ty::Error if key == "cause" => return Some(optional(UNKNOWN)),
        Ty::RegExp if key == "lastIndex" => return Some(Field::required(NUMBER)),
        Ty::RegExp if matches!(key, "source" | "flags") => STRING,
        Ty::Namespace("Math")
            if matches!(
                key,
                "PI" | "E" | "LN2" | "LN10" | "SQRT2" | "SQRT1_2" | "LOG10E" | "LOG2E"
            ) =>
        {
            NUMBER
        }
        Ty::Namespace("Number")
            if matches!(
                key,
                "MAX_SAFE_INTEGER"
                    | "MIN_SAFE_INTEGER"
                    | "EPSILON"
                    | "MAX_VALUE"
                    | "MIN_VALUE"
                    | "POSITIVE_INFINITY"
                    | "NEGATIVE_INFINITY"
                    | "NaN"
            ) =>
        {
            NUMBER
        }
        _ => {
            let signature = method(types, receiver, key)?;
            types.add(Ty::Func(signature))
        }
    };
    Some(Field {
        readonly: true,
        ..Field::required(ty)
    })
}

pub(super) fn method(types: &mut Types, receiver: TyId, key: &str) -> Option<FuncSig> {
    match types.get(types.base(receiver)) {
        Ty::Namespace(name) => static_method(types, name, key),
        Ty::Array(elem, ro) => array_method(types, *elem, *ro, key),
        Ty::Tuple(elems, ro) => {
            let members = elems.iter().map(|field| field.ty).collect::<Vec<_>>();
            let ro = *ro;
            let elem = types.union(members);
            array_method(types, elem, ro, key)
        }
        Ty::RegExpMatchArray => array_method(types, STRING, false, key),
        Ty::String | Ty::StringLit(_) | Ty::Template(_) => string_method(types, key),
        Ty::Number | Ty::NumberLit(_) => match key {
            "toString" | "toFixed" | "toExponential" | "toPrecision" => {
                Some(sig(&[], &[NUMBER], STRING))
            }
            "valueOf" => Some(sig(&[], &[], NUMBER)),
            _ => None,
        },
        Ty::RegExp if key == "test" => Some(sig(&[STRING], &[], BOOLEAN)),
        Ty::RegExp if key == "exec" => {
            let result = types.union([MATCH_ARRAY, NULL]);
            Some(sig(&[STRING], &[], result))
        }
        Ty::Map(k, v, ro) => map_method(types, receiver, *k, *v, *ro, key),
        Ty::Set(elem, ro) => set_method(types, receiver, *elem, *ro, key),
        Ty::Error if key == "toString" => Some(sig(&[], &[], STRING)),
        _ => None,
    }
}

fn static_method(types: &mut Types, namespace: &str, key: &str) -> Option<FuncSig> {
    let signature = match (namespace, key) {
        (
            "Math",
            "floor" | "ceil" | "round" | "trunc" | "abs" | "sqrt" | "sign" | "clz32" | "fround"
            | "acos" | "asin" | "atan" | "cbrt" | "cos" | "exp" | "log" | "log2" | "log10" | "sin"
            | "tan",
        ) => sig(&[NUMBER], &[], NUMBER),
        ("Math", "pow" | "imul" | "atan2") => sig(&[NUMBER, NUMBER], &[], NUMBER),
        ("Math", "min" | "max" | "hypot") => variadic(NUMBER, NUMBER),
        ("Number", "isFinite" | "isNaN" | "isInteger" | "isSafeInteger") => {
            sig(&[UNKNOWN], &[], BOOLEAN)
        }
        ("Number", "parseInt") => sig(&[STRING], &[NUMBER], NUMBER),
        ("Number", "parseFloat") => sig(&[STRING], &[], NUMBER),
        ("String", "fromCharCode" | "fromCodePoint") => variadic(NUMBER, STRING),
        ("Array", "isArray") => sig(&[UNKNOWN], &[], BOOLEAN),
        ("Array", "from" | "of") => variadic(UNKNOWN, UNKNOWN),
        ("Object", "keys") => {
            let array = types.add(Ty::Array(STRING, false));
            sig(&[UNKNOWN], &[], array)
        }
        ("Object", "values" | "entries") => sig(&[UNKNOWN], &[], UNKNOWN),
        ("Object", "fromEntries") => sig(&[UNKNOWN], &[], ANY),
        ("Object", "assign") => sig(&[UNKNOWN, UNKNOWN], &[], UNKNOWN),
        ("Object", "hasOwn") => {
            let key = types.union([STRING, NUMBER]);
            sig(&[UNKNOWN, key], &[], BOOLEAN)
        }
        ("Object", "is") => sig(&[UNKNOWN, UNKNOWN], &[], BOOLEAN),
        ("JSON", "parse") => sig(&[STRING], &[], ANY),
        ("JSON", "stringify") => sig(&[UNKNOWN], &[], STRING),
        ("Promise", "resolve") => sig(&[], &[UNKNOWN], UNKNOWN),
        _ => return None,
    };
    Some(signature)
}

fn string_method(types: &mut Types, key: &str) -> Option<FuncSig> {
    let signature = match key {
        "trim" | "trimStart" | "trimEnd" | "toLowerCase" | "toUpperCase" | "toWellFormed"
        | "toString" | "valueOf" => sig(&[], &[], STRING),
        "isWellFormed" => sig(&[], &[], BOOLEAN),
        "charAt" | "repeat" => sig(&[NUMBER], &[], STRING),
        "charCodeAt" => sig(&[NUMBER], &[], NUMBER),
        "codePointAt" => {
            let ty = types.union([NUMBER, UNDEFINED]);
            sig(&[NUMBER], &[], ty)
        }
        "at" => {
            let ty = types.union([STRING, UNDEFINED]);
            sig(&[NUMBER], &[], ty)
        }
        "slice" => sig(&[], &[NUMBER, NUMBER], STRING),
        "substring" => sig(&[NUMBER], &[NUMBER], STRING),
        "indexOf" | "lastIndexOf" => sig(&[STRING], &[NUMBER], NUMBER),
        "includes" | "startsWith" | "endsWith" => sig(&[STRING], &[NUMBER], BOOLEAN),
        "padStart" | "padEnd" => sig(&[NUMBER], &[STRING], STRING),
        "replace" | "replaceAll" => {
            let needle = types.union([STRING, REGEXP]);
            sig(&[needle, STRING], &[], STRING)
        }
        "split" => {
            let needle = types.union([STRING, REGEXP]);
            let array = types.add(Ty::Array(STRING, false));
            sig(&[needle], &[NUMBER], array)
        }
        "match" => {
            let needle = types.union([STRING, REGEXP]);
            let ret = types.union([MATCH_ARRAY, NULL]);
            sig(&[needle], &[], ret)
        }
        _ => return None,
    };
    Some(signature)
}

fn array_method(types: &mut Types, elem: TyId, readonly: bool, key: &str) -> Option<FuncSig> {
    let mutable = !readonly;
    let signature = match key {
        "push" | "unshift" if mutable => variadic(elem, NUMBER),
        "pop" | "shift" if mutable => {
            let ret = types.union([elem, UNDEFINED]);
            sig(&[], &[], ret)
        }
        "at" => {
            let ret = types.union([elem, UNDEFINED]);
            sig(&[NUMBER], &[], ret)
        }
        "reverse" if mutable => {
            let array = types.add(Ty::Array(elem, false));
            sig(&[], &[], array)
        }
        "fill" if mutable => {
            let array = types.add(Ty::Array(elem, false));
            sig(&[elem], &[NUMBER, NUMBER], array)
        }
        "splice" if mutable => {
            let array = types.add(Ty::Array(elem, false));
            FuncSig {
                rest: Some(elem),
                ..sig(&[NUMBER], &[NUMBER], array)
            }
        }
        "toSpliced" => {
            let array = types.add(Ty::Array(elem, false));
            FuncSig {
                rest: Some(elem),
                ..sig(&[NUMBER], &[NUMBER], array)
            }
        }
        "join" => sig(&[], &[STRING], STRING),
        "includes" => sig(&[elem], &[NUMBER], BOOLEAN),
        "indexOf" | "lastIndexOf" => sig(&[elem], &[NUMBER], NUMBER),
        "slice" => {
            let array = types.add(Ty::Array(elem, false));
            sig(&[], &[NUMBER, NUMBER], array)
        }
        "concat" => {
            let ro = types.add(Ty::Array(elem, true));
            let arg = types.union([ro, elem]);
            let array = types.add(Ty::Array(elem, false));
            variadic(arg, array)
        }
        "flat" => {
            let inner = element(types, elem).unwrap_or(elem);
            let array = types.add(Ty::Array(inner, false));
            sig(&[], &[NUMBER], array)
        }
        "with" => {
            let array = types.add(Ty::Array(elem, false));
            sig(&[NUMBER, elem], &[], array)
        }
        "toReversed" => {
            let array = types.add(Ty::Array(elem, false));
            sig(&[], &[], array)
        }
        "sort" | "toSorted" if mutable || key == "toSorted" => {
            let array = types.add(Ty::Array(elem, false));
            let cb = types.add(Ty::Func(FuncSig::fixed([elem, elem], NUMBER)));
            sig(&[], &[cb], array)
        }
        "keys" | "values" | "entries" => iterator_method(types, NUMBER, elem, key),
        _ => return None,
    };
    Some(signature)
}

fn map_method(
    types: &mut Types,
    receiver: TyId,
    key: TyId,
    value: TyId,
    readonly: bool,
    method: &str,
) -> Option<FuncSig> {
    Some(match method {
        "get" => {
            let ret = types.union([value, UNDEFINED]);
            sig(&[key], &[], ret)
        }
        "has" => sig(&[key], &[], BOOLEAN),
        "set" if !readonly => sig(&[key, value], &[], receiver),
        "delete" if !readonly => sig(&[key], &[], BOOLEAN),
        "clear" if !readonly => sig(&[], &[], VOID),
        "keys" | "values" | "entries" => iterator_method(types, key, value, method),
        _ => return None,
    })
}

fn set_method(
    types: &mut Types,
    receiver: TyId,
    element: TyId,
    readonly: bool,
    method: &str,
) -> Option<FuncSig> {
    Some(match method {
        "has" => sig(&[element], &[], BOOLEAN),
        "add" if !readonly => sig(&[element], &[], receiver),
        "delete" if !readonly => sig(&[element], &[], BOOLEAN),
        "clear" if !readonly => sig(&[], &[], VOID),
        "keys" | "values" | "entries" => iterator_method(types, element, element, method),
        _ => return None,
    })
}

fn iterator_method(types: &mut Types, key: TyId, value: TyId, method: &str) -> FuncSig {
    let ty = match method {
        "keys" => key,
        "values" => value,
        _ => pair(types, key, value),
    };
    let ret = types.add(Ty::IterableIterator(ty));
    sig(&[], &[], ret)
}

pub(super) fn pair(types: &mut Types, left: TyId, right: TyId) -> TyId {
    types.add(Ty::Tuple(
        vec![Field::required(left), Field::required(right)],
        false,
    ))
}

pub(super) fn element(types: &mut Types, receiver: TyId) -> Option<TyId> {
    match types.get(types.base(receiver)) {
        Ty::Array(elem, _) | Ty::Set(elem, _) | Ty::IterableIterator(elem) => Some(*elem),
        Ty::Map(key, value, _) => Some(pair(types, *key, *value)),
        Ty::String | Ty::StringLit(_) | Ty::Template(_) | Ty::RegExpMatchArray => Some(STRING),
        Ty::Tuple(fields, _) => {
            let fields = fields.clone();
            let values = fields
                .into_iter()
                .map(|field| types.optional(field))
                .collect::<Vec<_>>();
            Some(types.union(values))
        }
        Ty::Union(members) => {
            let values = members
                .clone()
                .into_iter()
                .map(|id| element(types, id))
                .collect::<Option<Vec<_>>>()?;
            Some(types.union(values))
        }
        Ty::Any => Some(ANY),
        Ty::Invalid | Ty::Never => Some(INVALID),
        _ => None,
    }
}

pub(super) fn is_object(types: &Types, id: TyId) -> bool {
    match types.get(types.base(id)) {
        Ty::Union(ids) => ids.iter().all(|&id| is_object(types, id)),
        Ty::Number
        | Ty::String
        | Ty::Boolean
        | Ty::Null
        | Ty::Undefined
        | Ty::Void
        | Ty::Unknown
        | Ty::NonNullUnknown
        | Ty::NumberLit(_)
        | Ty::StringLit(_)
        | Ty::BoolLit(_)
        | Ty::Template(_) => false,
        Ty::Never
        | Ty::Any
        | Ty::Invalid
        | Ty::Object(_)
        | Ty::Array(..)
        | Ty::Tuple(..)
        | Ty::Map(..)
        | Ty::Set(..)
        | Ty::RegExp
        | Ty::RegExpMatchArray
        | Ty::Error
        | Ty::Promise(_)
        | Ty::IterableIterator(_)
        | Ty::Func(_)
        | Ty::Overloads(_)
        | Ty::Brand { .. }
        | Ty::Namespace(_) => true,
    }
}
