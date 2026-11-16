export const start: number[] = [];

function fib(n: number): number {
  if (n < 2) {
    return n;
  }
  return fib(n - 1) + fib(n - 2);
}

function even(n: number): boolean {
  if (n === 0) {
    return true;
  }
  return odd(n - 1);
}

function odd(n: number): boolean {
  if (n === 0) {
    return false;
  }
  return even(n - 1);
}

function deep(n: number, seen: number[]): number {
  if (n === 0) {
    return seen.length;
  }
  seen.push(n);
  return deep(n - 1, seen);
}

export function handle(state: number[], msg: { n: number }): [number[], (number | boolean)[]] {
  const value = fib(msg.n);
  state.push(value);
  return [state, [value, even(msg.n * 100), odd(msg.n * 100 + 1), deep(msg.n * 150, []), state.length]];
}
