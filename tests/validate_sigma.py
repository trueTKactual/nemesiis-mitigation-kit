#!/usr/bin/env python3
"""Validate the NemesIIS kit's Sigma rules with pySigma and convert them to KQL (Microsoft XDR) as a cross-check.
Usage: python3 tests/validate_sigma.py   (needs: pip install pySigma pySigma-backend-kusto)"""
import sys, glob, os
from sigma.collection import SigmaCollection
from sigma.validators.core import validators as core_validators
from sigma.validation import SigmaValidator
here = os.path.dirname(os.path.abspath(__file__))
rules_dir = os.path.join(here, "..", "detections", "sigma")
files = sorted(glob.glob(os.path.join(rules_dir, "*.yml")))
coll = SigmaCollection.load_ruleset(files, collect_errors=True)
errs = [(str(r.source), e) for r in coll.rules for e in r.errors]
print(f"rules loaded: {len(coll.rules)} from {len(files)} files; parse errors: {len(errs)}")
for s, e in errs: print("  ERROR", s, e)
issues = SigmaValidator(core_validators.values()).validate_rules(coll.rules)
for i in issues:
    print("  VALIDATOR", type(i).__name__, [getattr(r,'title','') for r in i.rules][:1], getattr(i,'severity',''))
try:
    from sigma.backends.kusto import KustoBackend
    from sigma.pipelines.microsoftxdr import microsoft_xdr_pipeline
    be = KustoBackend(processing_pipeline=microsoft_xdr_pipeline())
    ok = fail = 0
    for r in coll.rules:
        if getattr(r, "logsource", None) is None:  # correlation rules
            continue
        try:
            q = be.convert_rule(r); ok += 1
        except Exception as ex:
            fail += 1; print("  KQL-CONVERT-SKIP", r.title, "->", type(ex).__name__, str(ex)[:120])
    print(f"KQL conversion (Microsoft XDR pipeline): {ok} converted, {fail} not convertible by this backend")
except Exception as ex:
    print("kusto backend unavailable:", ex)
sys.exit(1 if errs else 0)
