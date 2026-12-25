import zxcvbn from "zxcvbn";

export function strength(password: string, username?: string | null, name?: string) {
  const input = [username, username?.split("@")[0], name]
    .filter((x): x is string => !!x)
    .map((v) => v.slice(0, 80));
  // Bound the estimator's cost on long imported secrets.
  const score = zxcvbn(password.slice(0, 64), input).score;
  return password.length < 8 ? 0 : password.length < 12 ? Math.min(score, 1) : score;
}
