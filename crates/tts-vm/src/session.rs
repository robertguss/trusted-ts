use std::mem;
use std::rc::Rc;

use tts_engine::compiler::meta::ProgramMeta;
use tts_engine::engine::interp::{Machine, Step as VmStep};
use tts_engine::runtime::{check_image_type, encode_value_json, parse_json_image};
use tts_kernel::bytecode::Program;
use tts_kernel::names::{MESSAGE, NAME, Names};
use tts_kernel::region::Region;
use tts_kernel::value::{Tag, Value};
use tts_kernel::{End, Meter};

use crate::types::{EvalError, EvalErrorCode, EvalOptions, EvalResult, json_quote};

pub(crate) struct EvalKeys {
    pub suspend: u32,
    pub done: u32,
    pub cap: u32,
    pub args: u32,
    pub value: u32,
    pub ok: u32,
    pub err: u32,
}

pub(crate) struct CompiledInner {
    pub program: Program,
    pub names: Names,
    pub meta: ProgramMeta,
    pub opts: EvalOptions,
    pub keys: EvalKeys,
}

#[derive(Clone)]
pub struct CompiledEval {
    pub(crate) inner: Rc<CompiledInner>,
}

impl CompiledEval {
    pub(crate) fn from_parts(
        program: Program,
        mut names: Names,
        meta: ProgramMeta,
        opts: EvalOptions,
    ) -> Self {
        let keys = EvalKeys {
            suspend: names.intern_str("__tts_eval_suspend"),
            done: names.intern_str("__tts_eval_done"),
            cap: names.intern_str("cap"),
            args: names.intern_str("args"),
            value: names.intern_str("value"),
            ok: names.intern_str("__tts_eval_ok"),
            err: names.intern_str("__tts_eval_err"),
        };
        Self {
            inner: Rc::new(CompiledInner {
                program,
                names,
                meta,
                opts,
                keys,
            }),
        }
    }

    pub fn session(&self) -> Session {
        Session::new(self.clone())
    }

    pub fn meta(&self) -> &ProgramMeta {
        &self.inner.meta
    }

    pub fn options(&self) -> &EvalOptions {
        &self.inner.opts
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Step {
    Returned(EvalResult),
    Call { cap: String, args_json: String },
    Ended(EvalError),
}

pub fn format_step_json(step: &Step) -> String {
    match step {
        Step::Returned(res) => format!(
            "{{\"kind\":\"returned\",\"result\":{},\"fuelUsed\":{},\"peakBytes\":{}}}",
            res.result_json, res.fuel_used, res.peak_bytes
        ),
        Step::Call { cap, args_json } => format!(
            "{{\"kind\":\"call\",\"cap\":{},\"args\":{args_json}}}",
            json_quote(cap)
        ),
        Step::Ended(err) => format!(
            "{{\"kind\":\"ended\",\"error\":{},\"code\":{},\"fuelUsed\":{},\"peakBytes\":{}}}",
            json_quote(&err.message),
            json_quote(err.code.as_str()),
            err.fuel_used,
            err.peak_bytes
        ),
    }
}

enum State {
    Ready,
    Suspended {
        machine: Box<Machine>,
        fuel: i64,
        saved_frame: Value,
    },
    Done {
        fuel_used: u64,
        peak_bytes: usize,
    },
}

pub struct Session {
    compiled: CompiledEval,
    state: State,
}

fn initial_fuel(opts: &EvalOptions) -> i64 {
    opts.fuel_limit.min(i64::MAX as u64) as i64
}

fn elapsed_fuel(opts: &EvalOptions, remaining: i64) -> u64 {
    initial_fuel(opts).saturating_sub(remaining).max(0) as u64
}

fn classify_end(end: End, meter: &Meter, opts: &EvalOptions) -> EvalErrorCode {
    match end {
        End::Error => EvalErrorCode::Runtime,
        End::Stack => EvalErrorCode::Depth,
        End::Unsupported => EvalErrorCode::Unsupported,
        End::Stopped => EvalErrorCode::Runtime,
        End::Memory => {
            let cap = opts.cap_bytes.min(tts_kernel::region::MAX_BYTES);
            let rem = cap.saturating_sub(meter.used());
            if opts.alloc_limit < cap && rem >= opts.alloc_limit {
                EvalErrorCode::Alloc
            } else {
                EvalErrorCode::Memory
            }
        }
    }
}

impl Session {
    pub fn new(compiled: CompiledEval) -> Self {
        Self {
            compiled,
            state: State::Ready,
        }
    }

    pub fn fuel_used(&self) -> u64 {
        match &self.state {
            State::Ready => 0,
            State::Suspended { fuel, .. } => elapsed_fuel(&self.compiled.inner.opts, *fuel),
            State::Done { fuel_used, .. } => *fuel_used,
        }
    }

    pub fn peak_bytes(&self) -> usize {
        match &self.state {
            State::Ready => 0,
            State::Suspended { machine, .. } => machine.meter.peak(),
            State::Done { peak_bytes, .. } => *peak_bytes,
        }
    }

    pub fn close(mut self) {
        self.finish(self.fuel_used(), self.peak_bytes());
    }

    fn finish(&mut self, fuel_used: u64, peak_bytes: usize) {
        self.state = State::Done {
            fuel_used,
            peak_bytes,
        };
    }

    fn fail_now(
        &mut self,
        code: EvalErrorCode,
        message: impl Into<String>,
        fuel_used: u64,
        peak_bytes: usize,
    ) -> Step {
        self.finish(fuel_used, peak_bytes);
        Step::Ended(EvalError {
            code,
            message: message.into(),
            fuel_used,
            peak_bytes,
        })
    }

    fn fail_vm_end(&mut self, machine: &Machine, end: End, fuel_used: u64) -> Step {
        let inner = &self.compiled.inner;
        let code = classify_end(end, &machine.meter, &inner.opts);
        let peak_bytes = machine.meter.peak();
        let loc = machine
            .fault_location(&inner.program)
            .map(|(file, line, col)| format!("{file}:{line}:{col}: "))
            .unwrap_or_default();
        self.fail_now(
            code,
            format!("{loc}runtime fault ({})", end.as_str()),
            fuel_used,
            peak_bytes,
        )
    }

    pub fn start(&mut self, input_json: &str) -> Step {
        if !matches!(self.state, State::Ready) {
            return Step::Ended(EvalError {
                code: EvalErrorCode::Runtime,
                message: "session already started".to_string(),
                fuel_used: self.fuel_used(),
                peak_bytes: self.peak_bytes(),
            });
        }
        let inner = self.compiled.inner.clone();
        let opts = &inner.opts;
        let image = match parse_json_image(input_json, opts.json_depth, &inner.names) {
            Ok(img) => img,
            Err(msg) => return self.fail_now(EvalErrorCode::Input, msg, 0, 0),
        };
        if !inner.program.message.types.is_empty()
            && let Err(msg) = check_image_type(&inner.program.message, &image, &inner.names)
        {
            return self.fail_now(EvalErrorCode::Input, msg, 0, 0);
        }
        let spare = inner.program.spare(opts.depth_limit);
        let Some(region) = Region::map(opts.cap_bytes, spare) else {
            return self.fail_now(EvalErrorCode::Memory, "cannot map VM region", 0, 0);
        };
        let meter = Meter::new(opts.cap_bytes, opts.alloc_limit);
        let mut machine = Machine::new(region, meter, opts.depth_limit);
        machine.set_json_depth(opts.json_depth);

        let fn_params = inner.program.functions[inner.program.handle as usize].params as usize;
        let args = if inner.program.async_handle {
            match machine.region.load(&mut machine.meter, &image) {
                Ok(input_val) => vec![input_val, Value::UNDEFINED],
                Err(end) => return self.fail_vm_end(&machine, end, 0),
            }
        } else if fn_params == 0 {
            Vec::new()
        } else {
            match machine.region.load(&mut machine.meter, &image) {
                Ok(input_val) => vec![input_val],
                Err(end) => return self.fail_vm_end(&machine, end, 0),
            }
        };
        if let Err(end) = machine.start_fn(&inner.program, inner.program.handle, &args) {
            return self.fail_vm_end(&machine, end, 0);
        }
        self.drive(machine, initial_fuel(opts))
    }

    pub fn resume(&mut self, answer_json: &str) -> Step {
        let prev = mem::replace(
            &mut self.state,
            State::Done {
                fuel_used: 0,
                peak_bytes: 0,
            },
        );
        let State::Suspended {
            mut machine,
            fuel,
            saved_frame,
        } = prev
        else {
            self.state = prev;
            return Step::Ended(EvalError {
                code: EvalErrorCode::Runtime,
                message: "session is not suspended".to_string(),
                fuel_used: self.fuel_used(),
                peak_bytes: self.peak_bytes(),
            });
        };
        let inner = self.compiled.inner.clone();
        let fuel_used = elapsed_fuel(&inner.opts, fuel);
        let peak_bytes = machine.meter.peak();
        let image = match parse_json_image(answer_json, inner.opts.json_depth, &inner.names) {
            Ok(img) => img,
            Err(msg) => return self.fail_now(EvalErrorCode::Input, msg, fuel_used, peak_bytes),
        };
        let answer_val = match machine.region.load(&mut machine.meter, &image) {
            Ok(v) => v,
            Err(end) => return self.fail_vm_end(&machine, end, fuel_used),
        };
        let ctrl = match machine
            .region
            .new_object(&mut machine.meter, &[inner.keys.ok])
        {
            Ok(obj) => obj,
            Err(end) => return self.fail_vm_end(&machine, end, fuel_used),
        };
        machine.region.set_field(ctrl, 0, answer_val);
        if let Err(end) =
            machine.start_fn(&inner.program, inner.program.handle, &[saved_frame, ctrl])
        {
            return self.fail_vm_end(&machine, end, fuel_used);
        }
        self.drive(*machine, fuel)
    }

    pub fn resume_error(&mut self, error_message: &str) -> Step {
        let prev = mem::replace(
            &mut self.state,
            State::Done {
                fuel_used: 0,
                peak_bytes: 0,
            },
        );
        let State::Suspended {
            mut machine,
            fuel,
            saved_frame,
        } = prev
        else {
            self.state = prev;
            return Step::Ended(EvalError {
                code: EvalErrorCode::Runtime,
                message: "session is not suspended".to_string(),
                fuel_used: self.fuel_used(),
                peak_bytes: self.peak_bytes(),
            });
        };
        let inner = self.compiled.inner.clone();
        let fuel_used = elapsed_fuel(&inner.opts, fuel);
        let name_units: Vec<u16> = "Error".encode_utf16().collect();
        let msg_units: Vec<u16> = error_message.encode_utf16().collect();
        let ctrl = (|| -> Result<Value, End> {
            let name_val = machine.region.new_string(&mut machine.meter, &name_units)?;
            let msg_val = machine.region.new_string(&mut machine.meter, &msg_units)?;
            let err_obj = machine
                .region
                .new_object(&mut machine.meter, &[NAME, MESSAGE])?;
            machine.region.set_field(err_obj, 0, name_val);
            machine.region.set_field(err_obj, 1, msg_val);
            let ctrl = machine
                .region
                .new_object(&mut machine.meter, &[inner.keys.err])?;
            machine.region.set_field(ctrl, 0, err_obj);
            Ok(ctrl)
        })();
        let ctrl = match ctrl {
            Ok(v) => v,
            Err(end) => return self.fail_vm_end(&machine, end, fuel_used),
        };
        if let Err(end) =
            machine.start_fn(&inner.program, inner.program.handle, &[saved_frame, ctrl])
        {
            return self.fail_vm_end(&machine, end, fuel_used);
        }
        self.drive(*machine, fuel)
    }

    fn drive(&mut self, mut machine: Machine, mut fuel: i64) -> Step {
        let inner = self.compiled.inner.clone();
        let opts = &inner.opts;
        let step = machine.run_with_names(&inner.program, &inner.names, &mut fuel);
        let fuel_used = elapsed_fuel(opts, fuel);
        let peak_bytes = machine.meter.peak();
        match step {
            VmStep::Paused => self.fail_now(
                EvalErrorCode::Fuel,
                "fuel limit exceeded",
                fuel_used,
                peak_bytes,
            ),
            VmStep::Ended(end) => self.fail_vm_end(&machine, end, fuel_used),
            VmStep::Returned(val) => {
                if !inner.program.async_handle {
                    return match encode_value_json(
                        &machine.region,
                        &inner.names,
                        val,
                        opts.max_result_bytes,
                        opts.json_depth,
                    ) {
                        Ok(result_json) => {
                            self.finish(fuel_used, peak_bytes);
                            Step::Returned(EvalResult {
                                result_json,
                                fuel_used,
                                peak_bytes,
                            })
                        }
                        Err(msg) => {
                            self.fail_now(EvalErrorCode::Runtime, msg, fuel_used, peak_bytes)
                        }
                    };
                }
                let mut dummy = i64::MAX / 2;
                if val.tag() == Tag::Obj
                    && machine.region.field(val, inner.keys.done, &mut dummy) == Value::TRUE
                {
                    let res_val = machine.region.field(val, inner.keys.value, &mut dummy);
                    return match encode_value_json(
                        &machine.region,
                        &inner.names,
                        res_val,
                        opts.max_result_bytes,
                        opts.json_depth,
                    ) {
                        Ok(result_json) => {
                            self.finish(fuel_used, peak_bytes);
                            Step::Returned(EvalResult {
                                result_json,
                                fuel_used,
                                peak_bytes,
                            })
                        }
                        Err(msg) => {
                            self.fail_now(EvalErrorCode::Runtime, msg, fuel_used, peak_bytes)
                        }
                    };
                }
                if val.tag() == Tag::Obj
                    && machine.region.field(val, inner.keys.suspend, &mut dummy) == Value::TRUE
                {
                    let cap_val = machine.region.field(val, inner.keys.cap, &mut dummy);
                    if cap_val.tag() != Tag::Str {
                        return self.fail_now(
                            EvalErrorCode::Runtime,
                            "malformed async capability name",
                            fuel_used,
                            peak_bytes,
                        );
                    }
                    let cap = String::from_utf16_lossy(machine.region.units(cap_val));
                    let args_val = machine.region.field(val, inner.keys.args, &mut dummy);
                    let args_json = match encode_value_json(
                        &machine.region,
                        &inner.names,
                        args_val,
                        opts.max_result_bytes,
                        opts.json_depth,
                    ) {
                        Ok(s) => s,
                        Err(msg) => {
                            return self.fail_now(
                                EvalErrorCode::Runtime,
                                msg,
                                fuel_used,
                                peak_bytes,
                            );
                        }
                    };
                    self.state = State::Suspended {
                        machine: Box::new(machine),
                        fuel,
                        saved_frame: val,
                    };
                    return Step::Call { cap, args_json };
                }
                self.fail_now(
                    EvalErrorCode::Runtime,
                    "unexpected async return envelope",
                    fuel_used,
                    peak_bytes,
                )
            }
        }
    }
}
