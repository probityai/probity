// The linear-time test's child (test/iregexp.test.ts): argv is the pattern and the count of a's; the value is those a's
// and a ! that no tested pattern accepts (a letter class takes a c), so every way of matching fails. Prints the answer.
import { matches } from "../src/iregexp.ts";

const [pattern, count] = process.argv.slice(2);
process.stdout.write(String(matches(pattern, "a".repeat(Number(count)) + "!")));
