#[cfg(not(verus_keep_ghost))]
macro_rules! verus_kernel_impl {
    () => {};
    ($(#[$m:meta])* pub open spec $($rest:tt)*) => { $crate::verus_kernel!(@skip_item $($rest)*); };
    ($(#[$m:meta])* open spec $($rest:tt)*) => { $crate::verus_kernel!(@skip_item $($rest)*); };
    ($(#[$m:meta])* pub closed spec $($rest:tt)*) => { $crate::verus_kernel!(@skip_item $($rest)*); };
    ($(#[$m:meta])* closed spec $($rest:tt)*) => { $crate::verus_kernel!(@skip_item $($rest)*); };
    ($(#[$m:meta])* pub uninterp spec $($rest:tt)*) => { $crate::verus_kernel!(@skip_item $($rest)*); };
    ($(#[$m:meta])* uninterp spec $($rest:tt)*) => { $crate::verus_kernel!(@skip_item $($rest)*); };
    ($(#[$m:meta])* spec $($rest:tt)*) => { $crate::verus_kernel!(@skip_item $($rest)*); };
    ($(#[$m:meta])* pub proof $($rest:tt)*) => { $crate::verus_kernel!(@skip_item $($rest)*); };
    ($(#[$m:meta])* proof $($rest:tt)*) => { $crate::verus_kernel!(@skip_item $($rest)*); };
    ($(#[$m:meta])* broadcast $($rest:tt)*) => { $crate::verus_kernel!(@skip_item $($rest)*); };
    (@skip_item { $($body:tt)* } $($rest:tt)*) => { $crate::verus_kernel!($($rest)*); };
    (@skip_item ; $($rest:tt)*) => { $crate::verus_kernel!($($rest)*); };
    (@skip_item $t:tt $($rest:tt)*) => { $crate::verus_kernel!(@skip_item $($rest)*); };

    ($(#[$m:meta])* pub struct $name:ident $($rest:tt)*) => {
        $crate::verus_kernel!(@type_item [$(#[$m])* pub struct $name] $($rest)*);
    };
    ($(#[$m:meta])* struct $name:ident $($rest:tt)*) => {
        $crate::verus_kernel!(@type_item [$(#[$m])* struct $name] $($rest)*);
    };
    ($(#[$m:meta])* pub enum $name:ident $($rest:tt)*) => {
        $crate::verus_kernel!(@type_item [$(#[$m])* pub enum $name] $($rest)*);
    };
    (@type_item [$($h:tt)*] { $($fields:tt)* } $($rest:tt)*) => {
        $($h)* { $($fields)* }
        $crate::verus_kernel!($($rest)*);
    };
    (@type_item [$($h:tt)*] ; $($rest:tt)*) => {
        $($h)* ;
        $crate::verus_kernel!($($rest)*);
    };
    (@type_item [$($h:tt)*] $t:tt $($rest:tt)*) => {
        $crate::verus_kernel!(@type_item [$($h)* $t] $($rest)*);
    };

    ($(#[$m:meta])* pub trait $($rest:tt)*) => { $crate::verus_kernel!(@trait_head [$(#[$m])* pub trait] $($rest)*); };
    (@trait_head [$($h:tt)*] { $($items:tt)* } $($rest:tt)*) => {
        $($h)* { $crate::verus_kernel!(@trait_items $($items)*); }
        $crate::verus_kernel!($($rest)*);
    };
    (@trait_head [$($h:tt)*] $t:tt $($rest:tt)*) => { $crate::verus_kernel!(@trait_head [$($h)* $t] $($rest)*); };
    (@trait_items) => {};
    (@trait_items spec $($rest:tt)*) => { $crate::verus_kernel!(@trait_skip $($rest)*); };
    (@trait_items fn $name:ident $($rest:tt)*) => { $crate::verus_kernel!(@trait_fn [fn $name] $($rest)*); };
    (@trait_skip ; $($rest:tt)*) => { $crate::verus_kernel!(@trait_items $($rest)*); };
    (@trait_skip { $($b:tt)* } $($rest:tt)*) => { $crate::verus_kernel!(@trait_items $($rest)*); };
    (@trait_skip $t:tt $($rest:tt)*) => { $crate::verus_kernel!(@trait_skip $($rest)*); };
    (@trait_fn [$($h:tt)*] -> ( $pat:ident : $($ret:tt)+ ) $($rest:tt)*) => {
        $crate::verus_kernel!(@trait_fn [$($h)* -> $($ret)+] $($rest)*);
    };
    (@trait_fn [$($h:tt)*] requires $($rest:tt)*) => { $crate::verus_kernel!(@trait_fn_drop [$($h)*] $($rest)*); };
    (@trait_fn [$($h:tt)*] ensures $($rest:tt)*) => { $crate::verus_kernel!(@trait_fn_drop [$($h)*] $($rest)*); };
    (@trait_fn [$($h:tt)*] ; $($rest:tt)*) => { $($h)* ; $crate::verus_kernel!(@trait_items $($rest)*); };
    (@trait_fn [$($h:tt)*] $t:tt $($rest:tt)*) => { $crate::verus_kernel!(@trait_fn [$($h)* $t] $($rest)*); };
    (@trait_fn_drop [$($h:tt)*] ; $($rest:tt)*) => { $($h)* ; $crate::verus_kernel!(@trait_items $($rest)*); };
    (@trait_fn_drop [$($h:tt)*] $t:tt $($rest:tt)*) => { $crate::verus_kernel!(@trait_fn_drop [$($h)*] $($rest)*); };

    ($(#[$m:meta])* impl $($rest:tt)*) => { $crate::verus_kernel!(@impl_head [$(#[$m])* impl] $($rest)*); };
    (@impl_head [$($h:tt)*] { $($items:tt)* } $($rest:tt)*) => {
        $($h)* { $crate::verus_kernel!($($items)*); }
        $crate::verus_kernel!($($rest)*);
    };
    (@impl_head [$($h:tt)*] $t:tt $($rest:tt)*) => {
        $crate::verus_kernel!(@impl_head [$($h)* $t] $($rest)*);
    };

    ($(#[$m:meta])* pub const $name:ident : $ty:ty = $val:expr ; $($rest:tt)*) => {
        $(#[$m])* pub const $name : $ty = $val ;
        $crate::verus_kernel!($($rest)*);
    };
    ($(#[$m:meta])* const $name:ident : $ty:ty = $val:expr ; $($rest:tt)*) => {
        $(#[$m])* const $name : $ty = $val ;
        $crate::verus_kernel!($($rest)*);
    };

    ($(#[$m:meta])* pub fn $name:ident $($rest:tt)*) => {
        $crate::verus_kernel!(@fn_sig [$(#[$m])* pub fn $name] $($rest)*);
    };
    ($(#[$m:meta])* fn $name:ident $($rest:tt)*) => {
        $crate::verus_kernel!(@fn_sig [$(#[$m])* fn $name] $($rest)*);
    };
    (@fn_sig [$($h:tt)*] -> ( $pat:ident : $($ret:tt)+ ) $($rest:tt)*) => {
        $crate::verus_kernel!(@fn_sig [$($h)* -> $($ret)+] $($rest)*);
    };
    (@fn_sig [$($h:tt)*] requires $($rest:tt)*) => { $crate::verus_kernel!(@fn_drop [$($h)*] $($rest)*); };
    (@fn_sig [$($h:tt)*] ensures $($rest:tt)*) => { $crate::verus_kernel!(@fn_drop [$($h)*] $($rest)*); };
    (@fn_sig [$($h:tt)*] recommends $($rest:tt)*) => { $crate::verus_kernel!(@fn_drop [$($h)*] $($rest)*); };
    (@fn_sig [$($h:tt)*] decreases $($rest:tt)*) => { $crate::verus_kernel!(@fn_drop [$($h)*] $($rest)*); };
    (@fn_sig [$($h:tt)*] { $($body:tt)* } $($rest:tt)*) => {
        $($h)* { $crate::verus_kernel!(@block [] $($body)*) }
        $crate::verus_kernel!($($rest)*);
    };
    (@fn_sig [$($h:tt)*] $t:tt $($rest:tt)*) => { $crate::verus_kernel!(@fn_sig [$($h)* $t] $($rest)*); };
    (@fn_drop [$($h:tt)*] { $($b1:tt)* } else { $($b2:tt)* } $($rest:tt)*) => {
        $crate::verus_kernel!(@fn_drop [$($h)*] $($rest)*);
    };
    (@fn_drop [$($h:tt)*] { $($b:tt)* } , $($rest:tt)*) => {
        $crate::verus_kernel!(@fn_drop [$($h)*] $($rest)*);
    };
    (@fn_drop [$($h:tt)*] { $($body:tt)* } $($rest:tt)*) => {
        $($h)* { $crate::verus_kernel!(@block [] $($body)*) }
        $crate::verus_kernel!($($rest)*);
    };
    (@fn_drop [$($h:tt)*] $t:tt $($rest:tt)*) => { $crate::verus_kernel!(@fn_drop [$($h)*] $($rest)*); };

    (@block [$($out:tt)*]) => { { $($out)* } };
    (@block [$($out:tt)*] proof { $($p:tt)* } $($rest:tt)*) => {
        $crate::verus_kernel!(@block [$($out)*] $($rest)*)
    };
    (@block [$($out:tt)*] let ghost $g:ident = $ge:expr ; $($rest:tt)*) => {
        $crate::verus_kernel!(@block [$($out)*] $($rest)*)
    };
    (@block [$($out:tt)*] match $($rest:tt)*) => {
        $crate::verus_kernel!(@bmatch [$($out)*] [match] $($rest)*)
    };
    (@block [$($out:tt)*] while $($rest:tt)*) => {
        $crate::verus_kernel!(@bwhile_head [$($out)*] [while] $($rest)*)
    };
    (@block [$($out:tt)*] loop $($rest:tt)*) => {
        $crate::verus_kernel!(@bwhile_drop [$($out)*] [loop] $($rest)*)
    };
    (@block [$($out:tt)*] else { $($ebody:tt)* } $($rest:tt)*) => {
        $crate::verus_kernel!(@block [$($out)* else { $crate::verus_kernel!(@block [] $($ebody)*) }] $($rest)*)
    };
    (@block [$($out:tt)*] $id:ident { $f:ident : $($inner:tt)* } $($rest:tt)*) => {
        $crate::verus_kernel!(@block [$($out)* $id { $f : $($inner)* }] $($rest)*)
    };
    (@block [$($out:tt)*] { $($inner:tt)* } $($rest:tt)*) => {
        $crate::verus_kernel!(@block [$($out)* { $crate::verus_kernel!(@block [] $($inner)*) }] $($rest)*)
    };
    (@block [$($out:tt)*] $t:tt $($rest:tt)*) => {
        $crate::verus_kernel!(@block [$($out)* $t] $($rest)*)
    };
    (@bmatch [$($out:tt)*] [$($mh:tt)*] { $($arms:tt)* } $($rest:tt)*) => {
        $crate::verus_kernel!(@block [$($out)* $($mh)* { $($arms)* }] $($rest)*)
    };
    (@bmatch [$($out:tt)*] [$($mh:tt)*] $t:tt $($rest:tt)*) => {
        $crate::verus_kernel!(@bmatch [$($out)*] [$($mh)* $t] $($rest)*)
    };
    (@bwhile_head [$($out:tt)*] [$($wh:tt)*] invariant $($rest:tt)*) => {
        $crate::verus_kernel!(@bwhile_drop [$($out)*] [$($wh)*] $($rest)*)
    };
    (@bwhile_head [$($out:tt)*] [$($wh:tt)*] decreases $($rest:tt)*) => {
        $crate::verus_kernel!(@bwhile_drop [$($out)*] [$($wh)*] $($rest)*)
    };
    (@bwhile_head [$($out:tt)*] [$($wh:tt)*] { $($lbody:tt)* } $($rest:tt)*) => {
        $crate::verus_kernel!(@block [$($out)* $($wh)* { $crate::verus_kernel!(@block [] $($lbody)*) }] $($rest)*)
    };
    (@bwhile_head [$($out:tt)*] [$($wh:tt)*] $t:tt $($rest:tt)*) => {
        $crate::verus_kernel!(@bwhile_head [$($out)*] [$($wh)* $t] $($rest)*)
    };
    (@bwhile_drop [$($out:tt)*] [$($wh:tt)*] { $($b:tt)* } , $($rest:tt)*) => {
        $crate::verus_kernel!(@bwhile_drop [$($out)*] [$($wh)*] $($rest)*)
    };
    (@bwhile_drop [$($out:tt)*] [$($wh:tt)*] { $($lbody:tt)* } $($rest:tt)*) => {
        $crate::verus_kernel!(@block [$($out)* $($wh)* { $crate::verus_kernel!(@block [] $($lbody)*) }] $($rest)*)
    };
    (@bwhile_drop [$($out:tt)*] [$($wh:tt)*] $t:tt $($rest:tt)*) => {
        $crate::verus_kernel!(@bwhile_drop [$($out)*] [$($wh)*] $($rest)*)
    };
}

#[cfg(not(verus_keep_ghost))]
pub(crate) use verus_kernel_impl as verus_kernel;
