# SADL (zju3dv/SADL) - Confirm/Deny, joint review (TK's synthetic intelligence (SI) review staff)
Paper: arXiv:2611.21596v1 (Nov 16, 2026); under review at ICLR 2027 (Submission #11585, https://openreview.net/forum?id=feMFdRSPF4), not accepted. Repo HEAD 45dc31a (Nov 23, 2026), MIT license.

## Overall: PARTLY CONFIRMED (evidence: limited/preliminary)

### Confirmed
- Math (Sec 3.1 and Appendix A): BatchNorm blind spot (argued in Sec 3.1), excitation score bounds, transmission singular values <1, Eq. 13 gradient (finite-diff 3e-8), Proposition 1 - all verified numerically (local check script sadl_check.py). These are local properties of the loss, NOT a proof that SADL prevents collapse.
- Code matches the paper's loss in structure (formula, min-capacity, stop-gradient, no extra params, gamma/rho/eps/lambda_S), except the differences listed below (epsilon placement, regularizers.py:777-781; transmission normalizer, regularizers.py:234). CPU smoke test passed; published checkpoint downloads, SHA-256 matches, loads strictly.
- All 36 arXiv citations resolve and match. The control baselines (SIGReg, VISReg, QQWorld) are post-projector regularizers, the same placement used in LeJEPA (arXiv:2511.08544) and VICReg (ICLR 2022, OpenReview); VICReg (Bardes et al. 2022a) is cited in the paper's Introduction and Related Work but is not a paper baseline; VICReg ImageNet-100 experiments appear only in the README (lines 222-225) and project page.

### Partly confirmed
- Headline "collapse 50% -> 0%": collapses occur only with the Flash attention kernel; MATH-kernel baselines do not collapse but end degraded. In single-task runs SADL still leads them by 20-37 pts (Sec 4.4); in the joint runs (Table 1) the gaps are LeWM +33.0 and INTACT +54.4; the LeWM +33.0 compares Flash+SADL against a MATH baseline, since Table 1 has no LeWM MATH+SADL row; the INTACT +54.4 compares MATH+SADL 94.9 with MATH D-only 40.5. Released train.py is locked to Flash, so the MATH diagnostic cannot be rerun from documented commands.
- Independent reproducer (issue #3), with weight and learning rate already aligned to the paper: TwoRoom 87.33 +/- 2.60 and Reacher 78.11 +/- 3.36, vs paper 89.89 +/- 2.55 and 80.89 +/- 2.04. The authors attributed the gap to sample order, the omitted actor, prediction-projector (pred_proj) normalization (BatchNorm in their archived runs; none in the released intact.yaml, line 61, though the train.py path defaults to BatchNorm, protocol.py lines 11 and 52) and GPU differences. (The 0.003 vs 0.01 VISReg weight discrepancy is a separate item the authors acknowledged in issue #2.)
- README rescue claim 18.9% -> 68.3% is one seed's result (INTACT seed 42, Table 16). INTACT seed 0 was not rescued (28.9 -> 26.5); the table's highest value was 74.6 at lambda_S = 0.15. We infer (not tested) that the epsilon difference matters here, because the released code gives a zero penalty when demand has collapsed.

### Not supported / mismatches
- README ImageNet-100 claims (VICReg +8.4, BYOL +4.9, ViT-S/16) are not in the paper; no ImageNet-100/SSL code or config in the repo; project page says single seed.
- Epsilon placement: paper A.4/A.6 put eps inside logs (S=(log2)^2 at zero corner); default code has no inner eps, so S=0 when demand collapses.
- Released config differs from paper: SIGReg lambda_D 0.015 vs 0.03; batch 256 vs 1,024; seeds differ; stats pooled across tasks vs per-task; normalizer min(dH,dZ) vs min(dH,dZ,N-1); predictor is 2 layers vs the paper's 6 blocks (Table 8); predictor attention kernel Flash vs MATH.
- Missing pieces: scripts/install.sh, original launcher, 18 lazily imported kernel modules; training requires exactly 4 GPUs; eval hard-codes CUDA.

### Not verified
- We did not rerun any success rate ourselves (datasets 12.8-102 GB, GPU required). One outside reproducer got within about 2.6-2.8 points of the paper (issue #3 for the numbers; issue #2 for the weight/learning-rate discussion).

### New since Nov 23 (checked Dec 14, 2026)
- No arXiv v2 and no commits after 45dc31a. Issue #4 (Dec 14) is a one-line skeptical comment with no replies. One outside paper (arXiv:2612.07818, genomics) uses a loss it calls SADL (not a reproduction). No independent reproductions beyond the issue #3 reproducer.
