# SADL paper review (separate from NemesIIS)

**This folder is a separate machine-learning paper review. It is NOT part of the NemesIIS (CVE-2026-142748) countermeasure kit.** It has nothing to do with IIS, detection or mitigation, and nothing in the kit depends on it.

- **Subject:** SADL (Supply-Aware Demand Loss), arXiv:2611.21596. Code: github.com/zju3dv/SADL, reviewed at commit 45dc31a.
- **Paper status:** under review at ICLR 2027. **It has not been accepted.** This review is independent. It is not affiliated with or endorsed by the paper's authors or by ICLR.
- **Prepared for Thomas K. Morgan, II.** December 14, 2026.

## Contents
| Path | What it is |
|---|---|
| sadl-review-package-public.pdf | The full review package (15 pages): explainer, corrections, minimal math, sadl-lite appendix |
| sadl-explainer.md | SADL in plain English (one page) |
| sadl-confirm-deny.md | Which of the paper's claims are confirmed, partly confirmed, unsupported or unverified |
| sadl-corrections.md | Differences between the paper and the code release, with sources |
| sadl-minimal-math.md | The loss, step by step, with what is proven and what is only empirical |
| sadl-lite/ | A small CPU reference implementation of the SADL loss, with tests |
| LICENSE-UPSTREAM-MIT.txt | The upstream zju3dv/SADL MIT notice, verbatim |
| SHA256SUMS | Hashes of every file in this folder |

**Package PDF:** the 15-page package PDF (explainer, corrections, minimal math and sadl-lite appendix) is included as sadl-review-package-public.pdf. It was built from these public files.

## sadl-lite and its license
sadl-lite derives from zju3dv/SADL: it implements that project's loss as the paper describes it. zju3dv/SADL is released under the MIT License, **Copyright (c) 2026 Junhan Sun, Hao Zhao, and Guofeng Zhang**. The full notice is in LICENSE-UPSTREAM-MIT.txt and must stay with any copy of sadl-lite. See ../NOTICE for which copyright covers which files.

sadl-lite is a research toy. Its demo is not a reproduction of any paper result. See sadl-lite/README.md for how to run the tests. The five tests that compare against the original zju3dv/SADL loss run only when the SADL_REPO_MODEL environment variable points at a local clone's src/model, or when a clone is placed at sadl-lite/zju3dv-SADL; otherwise they skip.
