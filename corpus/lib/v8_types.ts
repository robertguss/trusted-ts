export interface ExtraCfg {
  readonly prefix?: string;
  readonly factor?: number;
  readonly tags?: string[];
}

export interface BagPayload {
  readonly alpha?: number;
  readonly beta?: string;
}

export function crunchSeries(limit: number, mult: number): [number, number] {
  let acc = 1;
  let seen = 0;
  for (let i = 1; i <= limit; i++) {
    if (i % 2 === 0) {
      continue;
    }
    if (i > 9) {
      break;
    }
    acc *= i + mult;
    ++seen;
  }
  acc /= 2;
  acc = Math.trunc(acc);
  acc %= 97;
  return [acc, seen];
}
