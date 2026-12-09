export type EvalErrorCode =
  | "typecheck"
  | "refusal"
  | "taint"
  | "input"
  | "fuel"
  | "memory"
  | "depth"
  | "alloc"
  | "runtime"
  | "unsupported";

export interface EvalLimits {
  capBytes?: number;
  allocLimit?: number;
  depthLimit?: number;
  fuelLimit?: number;
  jsonDepth?: number;
  maxResultBytes?: number;
}

export interface TaintPolicy {
  allowReplyLabels?: string[];
  sinkAllowLabels?: Record<string, string[]>;
}

export interface EvalOptions extends EvalLimits {
  input?: unknown;
  prelude?: string;
  typecheck?: boolean;
  allowReplyLabels?: string[];
  taintPolicy?: TaintPolicy;
  limits?: EvalLimits;
}

export type EvalOutcome<T = unknown> =
  | {
      ok: true;
      result: T;
      fuelUsed: number;
      peakBytes: number;
    }
  | {
      ok: false;
      error: string;
      code: EvalErrorCode;
      fuelUsed: number;
      peakBytes: number;
    };

export type ToolHandler = (...args: unknown[]) => unknown | Promise<unknown>;

export interface CodeModeOptions extends EvalOptions {
  code: string;
  tools?: Record<string, ToolHandler>;
}

export function evalTs<T = unknown>(code: string, options?: EvalOptions): EvalOutcome<T>;
export function runCodeMode<T = unknown>(options: CodeModeOptions): Promise<EvalOutcome<T>>;
