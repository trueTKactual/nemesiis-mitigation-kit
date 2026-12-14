# SADL corrections (zju3dv/SADL @ 45dc31a vs arXiv:2611.21596v1)
TK's synthetic intelligence (SI) review staff. Dec 14, 2026.
Paper status: arXiv:2611.21596v1 (the only version) is under review at ICLR 2027 (Submission #11585, https://openreview.net/forum?id=feMFdRSPF4), not accepted.
Builds on the confirm/deny report (sadl-confirm-deny.md). Reference code: sadl-lite/ (CPU tests: 19 passed, 0 failed; see sadl-lite/TEST_RESULTS.txt).

**Rule for this document:** every success rate below is the paper's own number. We did not rerun any training or evaluation (datasets 12.8–101.9 GB; training needs 4 GPUs, train.py:25; eval hard-codes CUDA, eval/protocol.py:150). "Tested here" means a CPU unit test on the loss in sadl-lite/, not a training run.

## Evidence labels (used throughout)
- **Proven:** only properties of the loss itself: the BatchNorm blind spot (Sec 3.1, Eq. 1; not an Appendix A item), the score bounds (Eq. 11–12), the gradient formula (Eq. 13–14), and Proposition 1 (Eq. 15).
- **Shown only empirically (paper's experiments):** that SADL prevents collapse; the 50%→0% figure; the effective-rank and prediction-loss gains; the success rates; the image results; the checkpoint rescue. These rest on: control: 3 seeds (10 in the collapse audit), ViT-Tiny, SR at epoch 1 and outcomes judged at epoch 2, joint runs extended to 5–10 epochs (C.1); image runs: ViT-S/8 and ResNet-18, 3–10 seeds, up to 800 epochs (App. H, Table 38).
- **Untested:** projectors without BatchNorm (Sec 5); larger models than ViT-S and ResNet-18; control training beyond 10 epochs; all of the README's ImageNet-100 claims.

---

## (a) ε placement in the demand q: paper and release disagree

**The disagreement.** The paper's implemented demand puts ε inside each log: q = exp{(1−α)·log(q_reg+ε) + α·log(q_exc+ε)} (Algorithm 1 line 4; App. A.4 "Zero-demand boundaries"; App. A.6 "Zero-demand limit"). At the all-zero corner this gives q = ε and, with k = 0, S = (log 2)² ≈ 0.4805 (App. A.4). The released default (mode reference_excitation_free_energy, α = 0.5, engine.py:57-60) computes q = q_reg^(1−α)·q_exc^α with **no inner ε** (regularizers.py:777-781 at 45dc31a; key line 780). Exact lines, checked at 45dc31a: the q statement opens at 776 (`target_health = (`), 777-778 are the two pow terms with no ε, 779 closes it, and 780 is `path_demand_free_energy = -torch.log(target_health + self.eps)`, where ε is added only outside q; 781 begins bridge_supply. Our earlier cite "776-780" and the review's "777-781" point at the same statement. So q = 0 whenever q_reg = 0, and then S = [log(0+ε) − log(k+ε)]₊² = 0 for every k ≥ 0. This is a deliberate choice in the release, not an oversight: the comment at regularizers.py:772-773 reads "Adding eps symmetrically makes the bridge exactly inactive at complete output collapse." So the release chooses S = 0 when q_reg = 0, while the paper (App. A.4, A.6: "the implemented q remains at an ε-controlled positive scale") keeps S positive there. The two documents disagree; the paper does not describe the code that was released.

**Why it matters.** The paper says S "remains active whenever a nonzero demand capacity exceeds the supply capacity" and uses that to explain checkpoint rescue (Sec 3.4, App. D.6). With the released code, any batch where D(Z) ≥ D(0) (so q_reg = 0) switches S off completely. Our CPU smoke test hit exactly this: near-collapsed H and Z gave q_reg = 0, S = 0, zero gradient (local smoke-test output smoke_loss_output.txt, row 3). Rescue is uneven even in the paper: README:217 cites 18.9%→68.3% (Table 16, INTACT seed 42, λ_S = 0.01), but INTACT seed 0 was not rescued (28.917→26.500, Table 16). The highest value in Table 16 is 74.583 (INTACT seed 42, H200 replicate, λ_S = 0.15). **We do not know** whether the paper's rescue checkpoints had q_reg = 0, or whether the authors' archived code had the inner ε. Linking the ε gap to any rescue outcome would be an inference, so we do not say the ε gap caused the seed-0 failure.

**Option that follows the paper (the choice sadl-lite makes).** To make the release match the paper, replace regularizers.py:776-780 (the statement the review cites as 777-781) with
\`\`\`python
target_health = torch.exp(
    (1.0 - self.demand_alpha) * torch.log(external_demand + self.eps)
    + self.demand_alpha * torch.log(attainable_demand + self.eps))   # = (q_reg+eps)^(1-a) (q_exc+eps)^a
path_demand_free_energy = -torch.log(target_health + self.eps)
\`\`\`
and update the comment at :770-773. Exponent order follows the paper: q_reg^(1−α)·q_exc^α. Which behavior is better in training is untested; the release's choice is coherent (no supply push when the Demand Regularizer is at its worst), the paper's choice keeps S on at that boundary.

**Tested here (sadl-lite, CPU):**
- With ε = 1e-6 (regularizers.py:514 default; Table 7), S at k = 0 is ≈190.87 for q = 1 and ≈172.20 for q = 0.5; the A.4 corner gives (log 2)² (test_penalty_values_at_k_zero).
- dS/dk at k = 0, q = 1 is finite but huge: ≈ −2.76×10⁷ (same test).
- Near collapse with q_reg = 0: the released code gives S = 0 and no gradient; sadl-lite gives S > 0 and a finite, nonzero ∇_H S (test_repo_zero_vs_lite_positive_when_demand_reference_collapses, test_near_collapse_gradient_nonzero_finite).
- Away from the boundary, sadl-lite matches the released loss: k_exc, k_tr, q_exc, q agree to ≤2e-6, S to ≤4e-6 relative, ∇_H to ≤1.8e-6 relative, over 4 random cases that exercise both the excitation and transmission branches (test_matches_repo_away_from_boundary).

**Limitation the paper's choice does NOT remove (App. A.6).** Putting ε inside the logs restores the *value* of the penalty at collapse, not the *gradient*. If H is exactly constant across samples (H = 1·h₀ᵀ), then Σ_H = 0 and Σ_HZ = 0, so ∇_H k = 0 for any ε, and ∇_H S = 0 even though S > 0 (test_exact_collapse_value_positive_gradient_zero). The gradient is nonzero only *near* collapse, while some per-sample variation remains. Exact collapse must be escaped by the task loss, the Demand Regularizer, or noise, not by S.

**Untested:** the patched repo code in training; any effect on the paper's success rates or rescue results.

---

## (b) Flash vs MATH attention

**What's wrong (precisely).** This is not "a bug" and not "only an artifact." The paper's collapse counts come from runs whose visual encoder uses the Flash attention kernel: LeWM D-only with SIGReg collapses in 5/10 seeds under Flash and 0/10 under MATH (all 10 MATH seeds end degraded), and Flash + SADL collapses in 0/10 (Table 1, Table 14, App. D). A paired component swap locates the *first* numerical drift: switching the visual encoder from MATH to Flash diverges at step 1 in 3/3 seeds, with a first measured encoder backward-gradient difference of 1.49×10⁻⁸ in one seed (Table 10, App. D.2). The paper then shows training amplifies that drift into rank loss (App. D.3). Under MATH, baselines still end degraded and SADL still leads.

In the release, train.py's path is locked to Flash: protocol.py:12 sets encoder_sdpa='all_flash', predictor_sdpa='flash', and protocol.py:49-50 raises "All attention uses Flash; no MATH fallback" for anything else. The library itself defaults to MATH (jepa.py:33-34, encoder_sdpa_layers="all_math", predictor_sdpa_backend="math"), and sdpa.py:17 supports "math", "flash", "inherit" plus aliases (sdpa.py:73-78). Paper Table 8 uses MATH for D-only encoders, Flash for SADL encoders, and MATH for the predictor.

**Fix.**
1. Make the kernel a documented config option: in protocol.py:49-50 accept encoder_sdpa ∈ {all_flash, all_math, first_half_math, last_half_math, or a per-layer list} and predictor_sdpa ∈ {flash, math}, and document the choice in docs/TRAINING.md. Proposed replacement for protocol.py:49-50:
\`\`\`python
    if c['predictor_sdpa'] not in ('flash', 'math'):
        raise ValueError('predictor_sdpa must be flash or math')
    # encoder_sdpa is validated per layer by collapse_study.sdpa.resolve_layer_backends
\`\`\`
2. State the claim's condition plainly (proposed README wording): *"The 50%→0% collapse result (paper Table 1/14) is for runs where the Flash kernel triggers collapse. Under the MATH kernel the D-only baselines do not collapse but end degraded, and SADL still leads by the paper's numbers: single-task +20.6 to +36.7 points (Sec 4.4, Table 4); joint four-task runs, INTACT 40.5→94.9 (+54.4, MATH D-only vs MATH +SADL, Table 1), and LeWM (Table 40, matched kernels) 30.9→63.9 under MATH and 32.1→63.4 under Flash at epoch 1, and 46.0→70.4 under MATH and 31.4→69.1 under Flash at epoch 2. In the paper's words (Sec 4.2): 'The gain of SADL is therefore not a backend effect.' These numbers have not been independently rerun."*

   Kernel caveat (checked in Table 1): the LeWM gap of +33.0 sometimes quoted from Table 1 (65.0 Flash+SADL vs 32.0 MATH D-only) mixes kernels, because Table 1 has no LeWM MATH+SADL row; use Table 40's matched pairs for LeWM instead. Its epoch-1 pairs (30.9→63.9 MATH, 32.1→63.4 Flash) line up with Table 1, which is also epoch 1; the epoch-2 pairs are 46.0→70.4 (MATH) and 31.4→69.1 (Flash). The INTACT pair (94.9 MATH+SADL vs 40.5 MATH D-only) is matched; note the spread across 3 seeds: ±0.4 with SADL vs ±8.5 without.

**Tested here (toy only).** (i) A 1.49e-8 relative perturbation of H changes ∇_H S by < 1e-5 relative (test_gradient_insensitive_to_tiny_perturbation): the penalty itself does not amplify a tiny one-step difference. (ii) In the CPU toy (below), injecting a 1.49e-8 relative noise into the encoder backward every step leaves the SADL result essentially unchanged: final mean-direction energy fraction 0.8457 vs 0.8454 (test_toy_sadl_same_under_perturbed_backward). This toy has no attention layer, no BF16, and no chaotic large-scale training, so it **does not** test the paper's Flash mechanism. **Untested:** the patched protocol.py; MATH-kernel reruns of any paper table.

---

## (c) Config differences between the paper and the release

Every row is verified against the file/line or issue cited. The release ("shared BatchNorm" recipe, README:231-245) is a different experiment from the paper's headline runs.

| # | Item | Paper | Release | Source |
|---|---|---|---|---|
| c1 | Predictor and shared modules | Task-specific prediction and control modules (App. C.1) with a six-block predictor (Table 8); capacity statistics per task (C.1, Sec 3.4); BN running buffers averaged across task workers (C.1) | One shared 2-layer, 4-head SharedCore used by both the predictor and the actor across all tasks; one synchronized BatchNorm over a task-balanced global batch of 256 (64 per task) | train_mixed.py:116 (SharedJEPA); shared_model.py:153-155; protocol.py:15 core_depth=2, core_heads=4; docs/TRAINING.md:51; README:163 (64 per task), README:166 (shared modules); intact.yaml:23 (depth 6, single-task path only) |
| c2 | Predictor attention | MATH (Table 8) | Flash | protocol.py:12; intact.yaml:7 |
| c3 | Encoder attention | D-only MATH; SADL Flash (Table 8) | Flash only | protocol.py:12, :49-50 |
| c4 | pred_proj normalization | BatchNorm1d in the archived runs (authors, issue #3) | Documented train.py path defaults to BatchNorm: pred_proj_norm='batch' (protocol.py:11; protocol.py:52 calls it the "release default"; engine.py:45-47). Single-task Hydra config has none: intact.yaml:61 norm_fn: null | issue #3 |
| c5 | VISReg supply weight λ_S | 0.01 (Table 18, per authors) | 0.003 | single_baseline.py:22; issue #2 |
| c6 | SIGReg λ_D | 0.03 (Table 7) | 0.015 | protocol.py:10; checkpoint training_config.json |
| c7 | Batch | 256 clips per task, 1,024 joint across 4 workers (Table 8) | global 256 (64 per GPU × 4) | protocol.py:14-15; docs/TRAINING.md:5 |
| c8 | Seeds | 0, 42, 3072 (Table 8) | 3072, 3073, 3074 | protocol.py:19; docs/TRAINING.md:21 |
| c9 | Capacity statistics | Per task, local batch, before gradient aggregation (Sec 3; App. C.1) | Gathered global mixed-task batch | engine.py:203-218 |
| c10 | Transmission normalizer m | min(d_H, d_Z, N−1) (Eq. 5) | min(d_H, d_Z) (rank = gram.size(0)) | regularizers.py:234 (and :294 fast path) |
| c11 | Excitation normalizer m | min(d, N−1) (Eq. 3; App. I.5) | d (maximum = d·log1p(γ)); scores also clamped to [0, 1] | regularizers.py:402, :429 (clamp on the next line) |
| c12 | LR schedule | Original launcher: constant 5e-4, no scheduler (authors, issue #2) | cosine with 1% warmup | protocol.py:7-8; issue #2 |

c10 and c11 make no difference when N−1 ≥ d, which holds for the control release (N = 256×8 samples vs d = 192). For images, App. H uses n = 256 image means with d_H = 384, so m_H = 255 and the two forms differ. The paper's headline image results (Table 38) use the original d·log(1+γ) normalizer, as the release does; the finite-batch Eq. 3 form appears only in Table 49 (gains change by ≤0.16 points, I.5). App. I.5 says "the original implementation divided the excitation function by d_U log(1 + γ)" and "the fixed-epoch image table (Table 38) retains the original normalization." **Paper inconsistency:** App. H says the Eq. 3 normalization "is active" for the image runs, which contradicts I.5. Both are fixed to the paper's form in sadl-lite, which also does not clamp.

**Paper-faithful config blocks.** Keys follow protocol.py COMMON. Items marked *code change* also need the patch noted; protocol.validate (protocol.py:40-57) currently rejects some of these values. None of this has been run.

\`\`\`yaml
# c1 predictor depth (code change: build jepa.JEPA with module.ARPredictor depth 6 per task,
#    instead of shared_model.SharedJEPA's shared core)
predictor: {type: per_task_ARPredictor, depth: 6, heads: 16, mlp_dim: 2048}   # intact.yaml:17-28
\`\`\`
\`\`\`yaml
# c2 + c3 attention kernels (code change: relax protocol.py:49)
encoder_sdpa: all_math        # D-only baselines (Table 8)
# encoder_sdpa: all_flash     # SADL runs (Table 8)
predictor_sdpa: math          # Table 8
\`\`\`
\`\`\`yaml
# c4 prediction projector normalization (archived runs, issue #3)
pred_proj_norm: batch         # single-task path: set intact.yaml pred_proj.norm_fn to torch.nn.BatchNorm1d
\`\`\`
\`\`\`yaml
# c5 VISReg supply weight (single-task baseline; code: single_baseline.py:22)
BRIDGES: {sig: 0.01, vis: 0.01, qq: 0.01}
# Table 18 lists no per-row lambda_S; the paper default is lambda_S = 0.01 for every Demand Regularizer
# (Table 7; Sec 4.1 "Unless noted otherwise, SADL uses alpha = 0.5 and lambda_S = 0.01"). The release has qq 0.003.
# The authors confirmed 0.01 only for the VISReg row (issue #2); qq = 0.01 follows the paper default.
# WEIGHTS (lambda_D) sig 0.03, vis 1.5, qq 3.5 already match Table 7 (single_baseline.py:21).
\`\`\`
\`\`\`yaml
# c6 SIGReg demand weight
sigreg_weight: 0.03
\`\`\`
\`\`\`yaml
# c7 batch: 256 clips per task, 1,024 joint over 4 workers
world_size: 4
micro_batch: 256
accumulation: 1
global_batch: 1024
\`\`\`
\`\`\`yaml
# c8 seeds
seeds: [0, 42, 3072]
\`\`\`
\`\`\`yaml
# c9 per-task capacity statistics (code change: call the regularizer once per task segment
#    in engine.py:203-218, i.e. segments = [micro_batch] * len(tasks), not [global_batch])
capacity_stats: per_task_local_batch
\`\`\`
\`\`\`yaml
# c10 + c11 normalizers (code change: regularizers.py:234/:294 rank -> min(rank, N-1);
#    :402/:429 maximum -> m*log1p(snr*d/m) with m = min(d, N-1))
transmission_normalizer: min_dH_dZ_Nminus1
excitation_normalizer: min_d_Nminus1
\`\`\`
\`\`\`yaml
# c12 learning-rate schedule of the original launcher (issue #2); note protocol.py:45-46
#    requires cosine for single-task runs
scheduler: constant
lr: 5.0e-4
warmup_fraction: 0.0
\`\`\`
\`\`\`yaml
# (a) epsilon placement: no config key exists; apply the regularizers.py:776-780 (= review's 777-781) patch above
\`\`\`

**Tested here:** c10/c11 only, as the paper form in sadl-lite (test_transmission_singular_values_below_one, test_excitation_invariance_and_bounds). **Untested:** everything else (needs GPUs and datasets).

---

## (d) README ImageNet-100 claims

**What's wrong.** README:220-225 (figure assets/sadl-ssl-aggressive.svg and text) says that on ImageNet-100 with ViT-S/16 SADL lifts VICReg by 8.4 and BYOL by 4.9 points. ImageNet-100 appears nowhere in the paper, and the paper reports no VICReg or BYOL results on it. VICReg is only cited (Bardes et al., 2022a: Introduction, Sec 2 (Related Work) and the References) and BYOL appears only in Related Work (Grill et al., 2020). Neither is a paper baseline: the control baselines are SIGReg, VISReg and QQWorld (Sec 4.1). The closest paper item is "VIC moments," one of the eight Demand Regularizers in Sec 4.5. The VICReg ImageNet-100 experiments appear only in README:222-225 and on the project page. The repo has no ImageNet-100 or SSL code or config. The project page's assets/js/ssl.js labels the run "ImageNet-100, ViT-S/16, 100 epochs, seed 0" (one seed; VICReg 52.02→60.44, BYOL 48.64→53.52).

**Fix.** Remove the section, or relabel it (proposed wording): *"Preliminary, unverified: single-seed (seed 0) project-page result, not in the paper (arXiv:2611.21596v1); no code or config in this repository."* **Tested:** no (nothing to run).

---

## New since Nov 23 (checked Dec 14, 2026)
- arXiv: no v2; only v1 (Nov 16, 2026) exists (https://arxiv.org/abs/2611.21596).
- Repo: no commits after 45dc31a (Nov 23, 2026); no pull requests.
- Issue #4 (opened Dec 14, 2026): a one-line skeptical comment, no technical content, no replies.
- arXiv:2612.07818 (bacterial genomics, Dec 4, 2026) uses a loss it calls SADL (not a reproduction).
- OpenReview: the authors posted 19 Official Comments on OpenReview on Nov 13, 2026 (numbered 1–19), and one more on Nov 17, 2026 (#23), per the OpenReview search API; reviews and scores were not retrieved.
- A Dec 13, 2026 X post by @DavidSunok47 (handle resembles the repo collaborator/HF owner DavidSunok; display name 'Junhan Sun') claiming to have "completely solved JEPA," with no paper, code or demo (https://x.com/DavidSunok47/status/2132123317746499813).
- No independent reproductions found besides issue #3 (with the setting discussion in issue #2).
(Source: citation checks by TK's synthetic intelligence (SI) review staff, 2026-12-14_citation-check.md sections A and C, and 2026-12-14_corrections-cite-pass.md. The OpenReview comment counts were checked via the OpenReview search API; the X post is a citation-check finding, not re-fetched.)

## What we could not fix
- Success rates, collapse counts and rescue results: not rerun (GPU + 12.8–101.9 GB data). All quoted numbers are the paper's.
- Missing pieces of the release: scripts/install.sh, train_multitask.py (original launcher, issue #3), and 18 lazily imported kernel modules that are not in the repo (fa4_partition, fa4_scheduled_forward, fa4_tiled, flash_native_ops, native_pixel_replay, sadl_batched_qkv, sadl_gelu_polynomial, sadl_mlp_bias, sadl_mlp_dual, sadl_mlp_parallel, sadl_norm, sadl_norm_backward_gemm, sadl_norm_statistics, sadl_parameter_cast, sadl_qkv, sadl_qkv_dgrad, sadl_residual_gemm, sadl_te_linear; each name is referenced in the code with no matching file, rechecked at 45dc31a). We cannot restore them.
- The exact-collapse gradient (∇_H S = 0 at constant H) is a property of the loss (App. A.6), not a code bug; no ε choice changes it.
