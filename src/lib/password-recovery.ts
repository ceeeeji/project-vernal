import { strength } from "./registration";

export function passwordError(password: string, confirmation: string) {
  const size = Array.from(password).length;
  if (size < 8 || size > 64) return "Use 8–64 characters.";
  if (strength(password) === "Weak") return "Include a symbol and use a longer or more varied password.";
  return password === confirmation ? "" : "The passwords do not match.";
}
export function answerError(answer: string, confirmation: string) {
  const size = Array.from(answer).length;
  if (size < 2 || size > 50 || !/^\p{L}+(?: \p{L}+)*$/u.test(answer))
    return "Use 2–50 letters with single spaces.";
  return answer === confirmation ? "" : "The answers do not match.";
}
