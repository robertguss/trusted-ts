type Weight = { category: string; weight: number };
type Score = { category: string; points: number; outOf: number };
type Student = { name: string; scores: Score[] };
type State = { weights: Weight[]; students: Student[] };
type Msg =
  | { kind: "record"; student: string; category: string; points: number; outOf: number }
  | { kind: "weight"; category: string; weight: number }
  | { kind: "average"; student: string }
  | { kind: "grade"; student: string };
type Reply =
  | { ok: true; scores: number }
  | { ok: true; weights: Weight[] }
  | { ok: true; average: number | null }
  | { ok: true; average: number; letter: string }
  | { ok: false; error: string };

export const start: State = {
  weights: [
    { category: "homework", weight: 30 },
    { category: "exam", weight: 50 },
    { category: "project", weight: 20 },
  ],
  students: [],
};

function weightOf(state: State, category: string): number | null {
  let i = 0;
  while (i < state.weights.length) {
    const entry = state.weights[i];
    if (entry !== undefined && entry.category === category) {
      return entry.weight;
    }
    i = i + 1;
  }
  return null;
}

function studentNamed(state: State, name: string): Student | null {
  let i = 0;
  while (i < state.students.length) {
    const student = state.students[i];
    if (student !== undefined && student.name === name) {
      return student;
    }
    i = i + 1;
  }
  return null;
}

function categoryPercent(student: Student, category: string): number | null {
  let points = 0;
  let outOf = 0;
  let i = 0;
  while (i < student.scores.length) {
    const score = student.scores[i];
    if (score !== undefined && score.category === category) {
      points = points + score.points;
      outOf = outOf + score.outOf;
    }
    i = i + 1;
  }
  if (outOf === 0) {
    return null;
  }
  return (points / outOf) * 100;
}

function weightedAverage(state: State, student: Student): number | null {
  let sum = 0;
  let used = 0;
  let i = 0;
  while (i < state.weights.length) {
    const entry = state.weights[i];
    if (entry !== undefined) {
      const percent = categoryPercent(student, entry.category);
      if (percent !== null) {
        sum = sum + percent * entry.weight;
        used = used + entry.weight;
      }
    }
    i = i + 1;
  }
  if (used === 0) {
    return null;
  }
  return sum / used;
}

function letterFor(average: number): string {
  if (average >= 90) {
    return "A";
  }
  if (average >= 80) {
    return "B";
  }
  if (average >= 70) {
    return "C";
  }
  if (average >= 60) {
    return "D";
  }
  return "F";
}

export function handle(state: State, msg: Msg): [State, Reply] {
  if (msg.kind === "weight") {
    if (msg.weight <= 0) {
      return [state, { ok: false, error: "bad_weight" }];
    }
    const existing = weightOf(state, msg.category);
    if (existing === null) {
      state.weights.push({ category: msg.category, weight: msg.weight });
    } else {
      let i = 0;
      while (i < state.weights.length) {
        const entry = state.weights[i];
        if (entry !== undefined && entry.category === msg.category) {
          entry.weight = msg.weight;
        }
        i = i + 1;
      }
    }
    return [state, { ok: true, weights: state.weights }];
  }
  if (msg.kind === "record") {
    if (weightOf(state, msg.category) === null) {
      return [state, { ok: false, error: "unknown_category" }];
    }
    if (msg.outOf <= 0 || msg.points < 0 || msg.points > msg.outOf) {
      return [state, { ok: false, error: "bad_score" }];
    }
    let student = studentNamed(state, msg.student);
    if (student === null) {
      student = { name: msg.student, scores: [] };
      state.students.push(student);
    }
    student.scores.push({ category: msg.category, points: msg.points, outOf: msg.outOf });
    return [state, { ok: true, scores: student.scores.length }];
  }
  const found = studentNamed(state, msg.student);
  if (found === null) {
    return [state, { ok: false, error: "unknown_student" }];
  }
  const average = weightedAverage(state, found);
  if (msg.kind === "average") {
    return [state, { ok: true, average }];
  }
  if (average === null) {
    return [state, { ok: false, error: "no_scores" }];
  }
  return [state, { ok: true, average, letter: letterFor(average) }];
}
