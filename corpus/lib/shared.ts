export type SharedItem = { key: string; weight: number; note?: string };

function clampPositive(n: number): number {
  return n < 0 ? 0 : n;
}

export function scoreItem(item: SharedItem): [string, number] {
  const { key, weight, note } = item;
  const bonus = note !== undefined ? note.length : 0;
  return [`${key}:${bonus}`, clampPositive(weight) + bonus];
}
