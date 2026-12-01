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
step rec-mypy bash -c "set -e; git -C '$root' cat-file -e $BASE^{commit}; rm -rf '$root/.base' && mkdir '$root/.base' && git -C '$root' archive $BASE packages/probity-records | tar -x -C '$root/.base'; B='$root/.base/packages/probity-records'; cd '$R' && { .venv/bin/mypy $RPY > '$root/.mypy-head.out' 2>&1 || true; }; cd \"\$B\" && { MYPYPATH=\"\$B/src\" '$R/.venv/bin/mypy' $RPY > '$root/.mypy-base.out' 2>&1 || true; }; '$R/.venv/bin/python' - '$root/.mypy-base.out' '$root/.mypy-head.out' <<'PY'
import collections, re, sys
def errors(p):
    c = collections.Counter()
    for line in open(p, encoding='utf-8'):
        m = re.match(r'^(\S+?):\d+(?::\d+)?: error: (.*)$', line.rstrip())
        if m: c[(m.group(1), m.group(2))] += 1
    return c
base, head = errors(sys.argv[1]), errors(sys.argv[2])
print('MYPY base errors', sum(base.values()), 'head errors', sum(head.values()))
assert sum(base.values()) + sum(head.values()) > 0 or open(sys.argv[2]).read().startswith('Success'), 'mypy ran neither run'
new = head - base
for (f, msg), n in sorted(new.items()): print('MYPY NEW', n, f, msg)
sys.exit(1 if new else 0)
PY"
step rec-tests bash -c "cd '$R' && .venv/bin/python -m pytest -q -p no:cacheprovider tests/test_grant_tools.py tests/test_grant_bodies.py tests/test_grants.py tests/test_constraint_value_key.py tests/test_constraint_url.py tests/test_grammar.py tests/test_break_it.py tests/test_reader_text.py tests/test_r9b_verify_attacks.py tests/test_refusal_registry.py tests/test_records.py tests/test_grants_attenuation.py tests/test_governance.py tests/test_quorum.py tests/test_quorum_sod.py tests/test_autonomous.py tests/test_possession_required.py"
step rec-vectors-fresh bash -c "cd '$R' && rm -rf '$root/.vec' && mkdir '$root/.vec' && .venv/bin/python scripts/gen_shared_vectors.py '$root/.vec' && for f in '$root'/.vec/*; do b=\$(basename \"\$f\"); if cmp -s \"\$f\" \"vectors/shared/\$b\"; then echo \"VEC SAME \$b\"; else echo \"VEC DIFF \$b\"; fi; done && for f in '$root'/.vec/*; do cmp \"\$f\" \"vectors/shared/\$(basename \"\$f\")\"; done"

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
step mut-py-bound-33 mutant py-bound-33 "$C" "$GT::test_the_bound_is_32_in_both_twins" test_the_bound_is_32_in_both_twins 'p="'"$C"'";s=open(p).read();a="MAX_DEPTH = 32\n";assert s.count(a)==1;open(p,"w").write(s.replace(a,"MAX_DEPTH = 33\n"))'

V="$root/packages/agent-evidence-verify"
step aev-sync bash -c "cd '$V' && uv sync -q --frozen --extra test"
step aev-ruff bash -c "cd '$V' && uv run --frozen ruff check src/agent_evidence_verify/decision_record.py tests/test_keyfree.py && uv run --frozen ruff format --check tests/test_keyfree.py"
step aev-tests bash -c "cd '$V' && uv run --frozen --extra test python -m pytest -q -p no:cacheprovider tests/test_keyfree.py tests/test_execution_evidence.py tests/test_verdict_codes.py tests/test_decision_record.py tests/test_decision_record_missing_is_held.py tests/test_agent_identity_statement.py tests/test_lifecycle_binding_scope.py"
vmutant() {  # name, file, pytest node id in test_keyfree.py (only the named test runs), python program
  ( cd "$V" && cp "$2" "$root/.v.orig" || exit 2
    uv run --frozen python -c "$4" || { echo "MUTANT $1 ANCHOR_MISSING"; cp "$root/.v.orig" "$2"; exit 2; }
    uv run --frozen --extra test python -m pytest -q -rfE -p no:cacheprovider "tests/test_keyfree.py::$3" > "$root/.vmut-$1.out" 2>&1; rc=$?
    cp "$root/.v.orig" "$2"; killed "$1" "$root/.vmut-$1.out" "$rc" '[ "$rc" = 1 ]' "$3" )
}
EE=src/agent_evidence_verify/execution_evidence.py
K=tests/test_keyfree.py
F=test_the_scan_finds_each_form_of_signing_code
step vmut-private-import vmutant private-import "$EE" test_no_module_of_the_package_holds_signing_code 'p="'"$EE"'";s=open(p).read();a="from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey\n";assert s.count(a)==1;open(p,"w").write(s.replace(a,a+"from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey as _K\n"))'
step vmut-wrong-key vmutant wrong-key "$EE" test_the_frozen_published_test_keys_are_the_public_halves_of_the_published_seeds 'p="'"$EE"'";s=open(p).read();a="496cbe15e391";assert s.count(a)==1;open(p,"w").write(s.replace(a,"596cbe15e391"))'
# The match-class rule off: `case object(sign=s)` binds the signing method and nothing else in that source is refused.
step vmut-no-match-rule vmutant no-match-rule "$K" "$F[match class keyword pattern]" 'p="'"$K"'";s=open(p).read();a="                if _refused_attribute(a) or a in REEXPORTED_ROUTES or _private(a)\n";assert s.count(a)==1;open(p,"w").write(s.replace(a,"                if False\n"))'
step vmut-no-getattr-rule vmutant no-getattr-rule "$K" "$F[getattr computed name]" 'p="'"$K"'";s=open(p).read();a="if node.id == \"getattr\" and id(node) not in literal_getattr:";assert s.count(a)==1;open(p,"w").write(s.replace(a,"if False:"))'
# A new third-party dependency admitted as a binding.
step vmut-import-list-open vmutant import-list-open "$K" "$F[a new dependency]" 'p="'"$K"'";s=open(p).read();a="    \"yaml\": MODULE(\"SafeLoader\", \"CSafeLoader\", \"load\"),\n";assert s.count(a)==1;open(p,"w").write(s.replace(a,"    \"requests\": VALUE,\n"+a))'
# `.sign` no longer a refused attribute: a plain `key.sign(m)` passes.
step vmut-sign-call-only vmutant sign-call-only "$K" "$F[sign call]" 'p="'"$K"'";s=open(p).read();a="        \"sign\",\n        \"pkcs12\",\n";assert s.count(a)==1;open(p,"w").write(s.replace(a,"        \"pkcs12\",\n"))'
# W1: the witness entry widened back to a prefix: every module under probity_observer.witness binds free.
step vmut-w1-witness-prefix vmutant w1-witness-prefix "$K" "$F[witness signer and cosign]" 'p="'"$K"'";s=open(p).read();a="        return dotted, BINDINGS[dotted]\n    return None\n";assert s.count(a)==1;open(p,"w").write(s.replace(a,"        return dotted, BINDINGS[dotted]\n    if dotted.startswith(\"probity_observer.witness.\"):\n        return dotted, None\n    return None\n"))'
# W2: a module entry's attribute table not checked.
step vmut-w2-no-table vmutant w2-no-table "$K" "$F[cryptography module attribute outside its table]" 'p="'"$K"'";s=open(p).read();a="            if kind == \"entry\" and parent.attr not in table_of(key, kind):\n";assert s.count(a)==1;open(p,"w").write(s.replace(a,"            if False:\n"))'
# W3: a bare read of a module entry admitted.
step vmut-w3-bare-read vmutant w3-bare-read "$K" "$F[module bound to another name]" 'p="'"$K"'";s=open(p).read();a="                bare_read(current, key, kind)\n                break\n";assert s.count(a)==1;open(p,"w").write(s.replace(a,"                break\n"))'
# W4: a getattr literal on a module entry not checked against its table.
step vmut-w4-getattr-table vmutant w4-getattr-table "$K" "$F[getattr literal outside a module table]" 'p="'"$K"'";s=open(p).read();a="                    literal.value in table_of(key, kind)\n                    and f\"{key}.{literal.value}\" not in CALL_GUARDS\n";assert s.count(a)==1;open(p,"w").write(s.replace(a,"                    True\n"))'
# W5: the P3 re-export set emptied. Its named form is the one only P3 refuses (`ast.sys` is a public name; the
# design's `tempfile._os` form is also refused by the private-name rule).
step vmut-w5-no-reexports vmutant w5-no-reexports "$K" "$F[re-export of sys through a free module by a public name]" 'p="'"$K"'";s=open(p).read();a="REEXPORTED_ROUTES = _reexported_route_names()\n";assert s.count(a)==1;open(p,"w").write(s.replace(a,"REEXPORTED_ROUTES: frozenset[str] = frozenset()\n"))'
# W6: one unused attribute added to the uvicorn table.
step vmut-w6-unused-entry vmutant w6-unused-entry "$K" test_every_table_entry_is_read 'p="'"$K"'";s=open(p).read();a="    \"uvicorn\": MODULE(\"run\"),\n";assert s.count(a)==1;open(p,"w").write(s.replace(a,"    \"uvicorn\": MODULE(\"run\", \"Config\"),\n"))'
# W7: a dotted import binds its top name free, with no table of the next segment.
step vmut-w7-dotted-free vmutant w7-dotted-free "$K" "$F[dotted import reaches a sibling module]" 'p="'"$K"'";s=open(p).read();a="                    bound.setdefault(parts[0], set()).add((\"parent\", parts[0]))\n";assert s.count(a)==1;open(p,"w").write(s.replace(a,"                    bound.setdefault(parts[0], set()).add((\"free\", \"\"))\n"))'

step ts-tests bash -c "cd '$N' && node --test test/keyfree.test.ts test/constraint-depth.test.ts test/shared.test.ts test/constraint-value-key.test.ts test/possession-required.test.ts"
step ts-typecheck-new bash -c "cd '$N' && { npx tsc --noEmit -p . > '$root/.tsc.out' 2>&1; grep -c 'error TS' '$root/.tsc.out'; ! grep -nE 'keyfree|constraint-depth' '$root/.tsc.out'; }"
tmutant() {  # name, file, test file, wanted test (also the name pattern: only matching tests run), python program
  ( cd "$N" && cp "$2" "$root/.t.orig" || exit 2
    python3 -c "$5" || { echo "MUTANT $1 ANCHOR_MISSING"; cp "$root/.t.orig" "$2"; exit 2; }
    timeout 900 node --test --test-name-pattern="$4" "$3" > "$root/.tmut-$1.out" 2>&1; rc=$?
    cp "$root/.t.orig" "$2"; killed "$1" "$root/.tmut-$1.out" "$rc" '[ "$rc" != 0 ]' "$4" )
}
VT=src/verify.ts
step tmut-bound-removed tmutant bound-removed "$VT" test/constraint-depth.test.ts "nested to depth" 'p="'"$VT"'";s=open(p).read();a="  if ((t === \"all\" || t === \"any\" || t === \"not\") && depth >= CONSTRAINT_MAX_DEPTH) return `constraint_member_invalid:${t}.of`;\n";assert s.count(a)==1;open(p,"w").write(s.replace(a,""))'
step tmut-bound-33 tmutant bound-33 "$VT" test/shared.test.ts "GBN2" 'p="'"$VT"'";s=open(p).read();a="export const CONSTRAINT_MAX_DEPTH = 32;";assert s.count(a)==1;open(p,"w").write(s.replace(a,"export const CONSTRAINT_MAX_DEPTH = 33;"))'
KT=test/keyfree.test.ts
# Literal keys only inside an element access: a string key in a destructuring pattern passes.
step tmut-literal-in-element-only tmutant literal-in-element-only "$KT" "$KT" "a string-keyed destructuring" 'p="'"$KT"'";s=open(p).read();a="&& !(n.parent && (ts.isImportDeclaration(n.parent) || ts.isExportDeclaration(n.parent)))) {";assert s.count(a)==1;open(p,"w").write(s.replace(a,"&& ts.isElementAccessExpression(n.parent) && ts.isStringLiteral(n)) {"))'
step tmut-crypto-namespace tmutant crypto-namespace "$KT" "$KT" "a node:crypto namespace import" 'p="'"$KT"'";s=open(p).read();a="found.push(`${line(n)}:node:crypto bound whole`);";assert s.count(a)==1;open(p,"w").write(s.replace(a,";"))'

steps_finish
