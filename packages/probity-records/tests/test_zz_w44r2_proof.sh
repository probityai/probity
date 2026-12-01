# w4-4 r2 repair proof at the pushed tip: touched files' tests, lints, mutants per twin, vector freshness, and the
# r1 verifier's probe files rerun for the regression diff. Run from the repository root by hpg_run.sh.
. "$HPG_STEPS"
set -u
root=$(pwd); echo "HEAD=$(git rev-parse HEAD 2>/dev/null || cat .hpg-commit 2>/dev/null)"
module load nodejs >/dev/null 2>&1 || true
echo "NODE=$(node --version 2>&1)"
unset VIRTUAL_ENV; export UV_NO_CONFIG=1

R="$root/packages/probity-records"
step rec-sync bash -c "cd '$R' && UV_PROJECT_ENVIRONMENT=.venv uv sync -q --frozen"
step rec-ruff bash -c "cd '$R' && .venv/bin/ruff check src/probity_records/constraints.py src/probity_records/grants.py src/probity_records/grant_body_vectors.py tests/test_grant_tools.py && .venv/bin/ruff format --check tests/test_grant_tools.py"
step rec-mypy bash -c "cd '$R' && .venv/bin/mypy src/probity_records/constraints.py src/probity_records/grants.py src/probity_records/grant_body_vectors.py"
step rec-tests bash -c "cd '$R' && .venv/bin/python -m pytest -q -p no:cacheprovider tests/test_grant_tools.py tests/test_grant_bodies.py tests/test_grants.py tests/test_constraint_value_key.py tests/test_constraint_url.py tests/test_grammar.py tests/test_break_it.py tests/test_reader_text.py tests/test_r9b_verify_attacks.py tests/test_refusal_registry.py"
step rec-vectors-fresh bash -c "cd '$R' && rm -rf '$root/.vec' && mkdir '$root/.vec' && .venv/bin/python scripts/gen_shared_vectors.py '$root/.vec' && for f in '$root'/.vec/*; do b=\$(basename \"\$f\"); if cmp -s \"\$f\" \"vectors/shared/\$b\"; then echo \"VEC SAME \$b\"; else echo \"VEC DIFF \$b\"; fi; done && cmp vectors/shared/grant_bodies.json '$root/.vec/grant_bodies.json'"
mutant() {  # name, file, test, python program; the test must turn red (exit 1)
  ( cd "$R" && cp "$2" "$root/.m.orig" || exit 2
    .venv/bin/python -c "$4" || { echo "MUTANT $1 ANCHOR_MISSING"; cp "$root/.m.orig" "$2"; exit 2; }
    timeout 900 .venv/bin/python -m pytest -q -x -p no:cacheprovider "$3" > "$root/.mut-$1.out" 2>&1; rc=$?
    cp "$root/.m.orig" "$2"; echo "MUTANT $1 pytest_rc=$rc"; [ "$rc" = 1 ] )
}
C=src/probity_records/constraints.py
step mut-py-bound-removed mutant py-bound-removed "$C" tests/test_grant_tools.py 'p="'"$C"'";s=open(p).read();a="    if kind in (\"all\", \"any\", \"not\") and depth >= MAX_DEPTH:\n        return f\"constraint_member_invalid:{kind}.of\"\n";assert s.count(a)==1;open(p,"w").write(s.replace(a,""))'
step mut-py-bound-33 mutant py-bound-33 "$C" tests/test_grant_tools.py 'p="'"$C"'";s=open(p).read();a="MAX_DEPTH = 32\n";assert s.count(a)==1;open(p,"w").write(s.replace(a,"MAX_DEPTH = 33\n"))'

V="$root/packages/agent-evidence-verify"
step aev-sync bash -c "cd '$V' && uv sync -q --frozen --extra test"
step aev-ruff bash -c "cd '$V' && uv run --frozen ruff check src/agent_evidence_verify/decision_record.py tests/test_keyfree.py && uv run --frozen ruff format --check tests/test_keyfree.py"
step aev-tests bash -c "cd '$V' && uv run --frozen --extra test python -m pytest -q -p no:cacheprovider tests/test_keyfree.py tests/test_execution_evidence.py tests/test_verdict_codes.py tests/test_decision_record.py tests/test_decision_record_missing_is_held.py tests/test_agent_identity_statement.py tests/test_lifecycle_binding_scope.py"
vmutant() {  # name, file, python program; test_keyfree.py must turn red
  ( cd "$V" && cp "$2" "$root/.v.orig" || exit 2
    uv run --frozen python -c "$3" || { echo "MUTANT $1 ANCHOR_MISSING"; cp "$root/.v.orig" "$2"; exit 2; }
    uv run --frozen --extra test python -m pytest -q -p no:cacheprovider tests/test_keyfree.py > "$root/.vmut-$1.out" 2>&1; rc=$?
    cp "$root/.v.orig" "$2"; echo "MUTANT $1 pytest_rc=$rc"; [ "$rc" = 1 ] )
}
EE=src/agent_evidence_verify/execution_evidence.py
K=tests/test_keyfree.py
step vmut-private-import vmutant private-import "$EE" 'p="'"$EE"'";s=open(p).read();a="from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey\n";assert s.count(a)==1;open(p,"w").write(s.replace(a,a+"from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey as _K\n"))'
step vmut-wrong-key vmutant wrong-key "$EE" 'p="'"$EE"'";s=open(p).read();a="496cbe15e391";assert s.count(a)==1;open(p,"w").write(s.replace(a,"596cbe15e391"))'
step vmut-no-match-rule vmutant no-match-rule "$K" 'p="'"$K"'";s=open(p).read();a="for a in node.kwd_attrs if _refused_attribute(a)]";assert s.count(a)==1;open(p,"w").write(s.replace(a,"for a in node.kwd_attrs if False]"))'
step vmut-no-getattr-rule vmutant no-getattr-rule "$K" 'p="'"$K"'";s=open(p).read();a="if node.id == \"getattr\" and id(node) not in literal_getattr:";assert s.count(a)==1;open(p,"w").write(s.replace(a,"if False:"))'
step vmut-import-list-open vmutant import-list-open "$K" 'p="'"$K"'";s=open(p).read();a="    \"__future__\", \"argparse\",";assert s.count(a)==1;open(p,"w").write(s.replace(a,"    \"__future__\", \"subprocess\", \"importlib\", \"ctypes\", \"operator\", \"argparse\","))'
step vmut-sign-call-only vmutant sign-call-only "$K" 'p="'"$K"'";s=open(p).read();a="    \"sign\", \"pkcs12\",";assert s.count(a)==1;open(p,"w").write(s.replace(a,"    \"pkcs12\","))'

N="$root/node/probity-records-verify"
step ts-npm-ci bash -c "cd '$N' && npm ci --silent"
step ts-tests bash -c "cd '$N' && node --test test/keyfree.test.ts test/constraint-depth.test.ts test/shared.test.ts test/constraint-value-key.test.ts"
step ts-typecheck-new bash -c "cd '$N' && { npx tsc --noEmit -p . > '$root/.tsc.out' 2>&1; grep -c 'error TS' '$root/.tsc.out'; ! grep -nE 'keyfree|constraint-depth' '$root/.tsc.out'; }"
tmutant() {  # name, file, test, python program; the node test must fail
  ( cd "$N" && cp "$2" "$root/.t.orig" || exit 2
    python3 -c "$4" || { echo "MUTANT $1 ANCHOR_MISSING"; cp "$root/.t.orig" "$2"; exit 2; }
    timeout 900 node --test "$3" > "$root/.tmut-$1.out" 2>&1; rc=$?
    cp "$root/.t.orig" "$2"; echo "MUTANT $1 node_rc=$rc"; [ "$rc" != 0 ] )
}
VT=src/verify.ts
step tmut-bound-removed tmutant bound-removed "$VT" test/constraint-depth.test.ts 'p="'"$VT"'";s=open(p).read();a="  if ((t === \"all\" || t === \"any\" || t === \"not\") && depth >= CONSTRAINT_MAX_DEPTH) return `constraint_member_invalid:${t}.of`;\n";assert s.count(a)==1;open(p,"w").write(s.replace(a,""))'
step tmut-bound-33 tmutant bound-33 "$VT" test/shared.test.ts 'p="'"$VT"'";s=open(p).read();a="export const CONSTRAINT_MAX_DEPTH = 32;";assert s.count(a)==1;open(p,"w").write(s.replace(a,"export const CONSTRAINT_MAX_DEPTH = 33;"))'
KT=test/keyfree.test.ts
step tmut-literal-in-element-only tmutant literal-in-element-only "$KT" "$KT" 'p="'"$KT"'";s=open(p).read();a="&& !(n.parent && (ts.isImportDeclaration(n.parent) || ts.isExportDeclaration(n.parent)))) {";assert s.count(a)==1;open(p,"w").write(s.replace(a,"&& ts.isElementAccessExpression(n.parent) && ts.isStringLiteral(n)) {"))'
step tmut-crypto-namespace tmutant crypto-namespace "$KT" "$KT" 'p="'"$KT"'";s=open(p).read();a="found.push(`${line(n)}:node:crypto bound whole`);";assert s.count(a)==1;open(p,"w").write(s.replace(a,";"))'

steps_finish
