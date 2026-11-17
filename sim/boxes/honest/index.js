export const add = (a, b) => a + b;
export const join = (...parts) => parts.join("-");
export const size = (value) => String(value).length;
export const later = (time, value) => new Promise((done) => setTimeout(() => done(value), time));
