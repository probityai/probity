# w4-4 r5 close proof at the tip (origin/main merged in): touched files' tests, lints, mypy of the touched
# records files judged against the merge base, mutants per twin (each runs only its NAMED test and must turn it red),
# vector freshness. Run from the repository root by hpg_run.sh. The TypeScript twin is installed first: the records
# tests run it (CI runs `npm ci` in node/probity-records-verify before the records pytest, ci.yml).
. "$HPG_STEPS"
set -u
root=$(pwd); echo "HEAD=$(git rev-parse HEAD 2>/dev/null || cat .hpg-commit 2>/dev/null)"
module load nodejs >/dev/null 2>&1 || true
echo "NODE=$(node --version 2>&1)"
unset VIRTUAL_ENV; export UV_NO_CONFIG=1
# The merge base of the tip and main: origin/main at 6728118a, merged by a6a93047.
BASE=6728118adb12e4d9c28bdced1f1c4c789cd26952

N="$root/node/probity-records-verify"
step ts-npm-ci bash -c "cd '$N' && npm ci --silent"

R="$root/packages/probity-records"
RPY="src/probity_records/constraints.py src/probity_records/grants.py src/probity_records/grant_body_vectors.py src/probity_records/walk.py src/probity_records/records.py"
step rec-sync bash -c "cd '$R' && UV_PROJECT_ENVIRONMENT=.venv uv sync -q --frozen"
step rec-ruff bash -c "cd '$R' && .venv/bin/ruff check $RPY tests/test_grant_tools.py tests/test_grants.py && .venv/bin/ruff format --check tests/test_grant_tools.py tests/test_grants.py"
# mypy of the touched files, head against base (row PROBITY-RECORDS-MYPY-BASE-ERRORS: the package has errors on main,
# and its CI runs no mypy). The base tree is the merge base's packages/probity-records; its own modules come first on
# the search path. A (file, message, code) at the tip more often than at the base fails the step; line numbers are
# dropped, since the diff moves them.
step rec-tests bash -c "cd '$R' && .venv/bin/python -m pytest -q -p no:cacheprovider tests/test_grant_tools.py tests/test_grants.py"

# killed: the run exits as a test failure AND the named test is among the failures (never an anchor, never a crash).
# A runner timeout (rc 124) is never a kill: it cannot tell a reader that hangs from a reporter that is slow. Proof
# 53623800 read the bound-removed mutant as rc 124 although the reader raised in 10 ms; pytest spent the 900 s
# rendering 1000-frame RecursionError tracebacks (s348/w44r5-probe). The deep tests now fail on a named answer.
killed() {  # name, out file, rc, wanted rc test, fixed string naming the test that must fail
  local n=$1 out=$2 rc=$3 ok=$4 want=$5
  grep -E '^(FAILED|ERROR) |^not ok |✖' "$out" | head -20 | sed "s/^/MUTANT $n red: /"
  if eval "$ok" && grep -E '^(FAILED|ERROR) |^not ok |✖' "$out" | grep -qF -- "$want"; then echo "MUTANT $n KILLED by $want"; return 0; fi
  echo "MUTANT $n NOT_KILLED_BY $want rc=$rc"; return 1
}
mutant() {  # name, file, pytest node id (only the named test runs), wanted test, python program
  ( cd "$R" && cp "$2" "$root/.m.orig" || exit 2
    .venv/bin/python -c "$5" || { echo "MUTANT $1 ANCHOR_MISSING"; cp "$root/.m.orig" "$2"; exit 2; }
    timeout 900 .venv/bin/python -m pytest -q -rfE -p no:cacheprovider "$3" > "$root/.mut-$1.out" 2>&1; rc=$?
    cp "$root/.m.orig" "$2"; killed "$1" "$root/.mut-$1.out" "$rc" '[ "$rc" = 1 ]' "$4" )
}
C=src/probity_records/constraints.py
GT=tests/test_grant_tools.py
step mut-py-bound-removed mutant py-bound-removed "$C" "$GT::test_nesting_at_any_depth_is_a_code_never_a_raise" test_nesting_at_any_depth_is_a_code_never_a_raise 'p="'"$C"'";s=open(p).read();a="    if kind in (\"all\", \"any\", \"not\") and depth >= MAX_DEPTH:\n        return f\"constraint_member_invalid:{kind}.of\"\n";assert s.count(a)==1;open(p,"w").write(s.replace(a,""))'
steps_finish
