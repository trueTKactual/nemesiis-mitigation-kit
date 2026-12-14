# SADL minimal math (corrected ε placement)
For TK's synthetic intelligence (SI) review staff to check, step by step. Paper: arXiv:2611.21596v1, under review at ICLR 2027 (Submission #11585, https://openreview.net/forum?id=feMFdRSPF4), not accepted. Code reference: sadl-lite/sadl_lite.py.
Labels: **[P]** proven, with its paper reference (Sec 3.1 or Appendix A); **[D]** a definition (nothing to prove); **[H]** a heuristic or design choice; **[N]** a numeric value to check.
Defaults (Table 7): γ = 9, ρ = 10⁻³, ε = 10⁻⁶, α = 1/2, λ_S = 0.01.

## Statistics
**S1 [D]** (Eq. 2). For U ∈ ℝ^{N×d}: μ_U = (1/N)Uᵀ1, Ū = U − 1μ_Uᵀ, Σ_U = (1/N)ŪᵀŪ, e_U = max(‖U‖_F²/(N d), ε), τ_U = max(tr(Σ_U)/d, ε).

## Supply side (gradient flows to H)
**S2 [D]** Excitation (Eq. 3): F_exc(U) = log det(I + γΣ_U/e_U) / (m_U log(1 + γ d/m_U)), with m_U = min(d, N−1).
**S3 [P]** 0 ≤ F_exc ≤ 1, with F_exc = 1 only for a batch that is both zero-mean and as isotropic as rank m_U allows (e_U counts the energy of the mean, so any shared mean lowers the score; e.g. unit-variance isotropic data shifted by 0.5 in every coordinate gives log(1+9/1.25)/log(10) = 0.914); invariant to rotation, and to scaling when the floor is inactive (App. A, Eq. 11; log-concavity / Jensen). Numerically checked: sadl_check.py item 2; sadl-lite test_excitation_invariance_and_bounds.
**S4 [D]** Transmission (Eqs. 4–5): A_H = Σ_H + ρτ_H I, A_Z = Σ_Z + ρτ_Z I, Σ_HZ = (1/N)H̄ᵀZ̄, K = A_H^{−1/2} Σ_HZ A_Z^{−1/2}, F_tr(H,Z) = Σ_i log(1+γ s_i²) / (m log(1+γ)), s_i = singular values of K, m = min(d_H, d_Z, N−1). τ_H stays on the autograd path.
**S5 [P]** 0 ≤ s_i < 1 (Schur complement of the ridge-augmented joint covariance), hence 0 ≤ F_tr ≤ rank(Σ_HZ)/m ≤ 1 (App. A, Eq. 12). Cholesky whitening L_H⁻¹ Σ_HZ L_Z⁻ᵀ has the same singular values (App. B). For H = Z isotropic: F_tr = log(1+γ/(1+ρ)²)/log(1+γ) (App. A).
**S6 [D]** k_exc = F_exc(H), k_tr = F_tr(H, sg(Z)), k = min(k_exc, k_tr) (Eq. 8).
**S7 [P]** k ≥ q ⇔ k_exc ≥ q and k_tr ≥ q (App. A, supply-bound derivation). Trivial property of min.
**S8 [H]** Combining two differently normalized scores by min is a "data-processing-inspired proxy, not a data-processing theorem" (regularizers.py docstring, CanonicalCapacityMatching). **The capacities are second-order scores, not mutual information** (Sec 3.2; regularizers.py:199).

## Demand side (detached: no gradient)
**S9 [D]** q_reg = clip(1 − D(sg(Z))/D(0), 0, 1) (Eq. 6), D(0) = Demand Regularizer on a zero input, assumed finite and > 0.
**S10 [P]** q_reg is invariant to D ↦ cD, c > 0 (App. A.4).
**S11 [D]** q_exc = F_exc(sg(Z)).
**S12 [D] corrected** q = exp{(1−α) log(q_reg+ε) + α log(q_exc+ε)} = (q_reg+ε)^{1−α}(q_exc+ε)^{α}, then stop-gradient (Algorithm 1 line 4; App. A.4, A.6). Exponent order as in the paper. The release (regularizers.py:777-781, key line 780; the q statement spans 776-779) deliberately uses q_reg^{1−α} q_exc^{α} with no inner ε; its comment at :772-773 reads "Adding eps symmetrically makes the bridge exactly inactive at complete output collapse." Paper (A.4) and release disagree: the release chooses S = 0 when q_reg = 0. sadl-lite follows the paper as a choice.
**S13 [P]** The ideal q* = q_reg^{1−α}q_exc^{α} is the unique minimizer of the log-space barycenter F_α; at α = 1/2 it is the log-space minimax point (App. A.4). Checked: sadl_check.py item 6. **[H]** The *choice* α = 1/2 is a design choice (no learned weight).
**S14 [P]** At α = 1/2: ε ≤ q ≤ 1+ε. Corners: q_reg = q_exc = 1 → q = 1+ε; q_reg = 0, q_exc = c > 0 → q = √(ε(c+ε)) (e.g. c = 0.5 → 7.07×10⁻⁴); q_reg = q_exc = 0 → q = ε (App. A.4).

## Penalty
**S15 [D]** S = [log(q+ε) − log(k+ε)]₊², [x]₊ = max(x,0) (Eq. 9). Loss term λ_S·S (Eq. 10).
**S16 [P]** S ≥ 0, and S = 0 ⇔ k ≥ q (by construction; App. A.5).
**S17 [N]** At k = 0, ε = 10⁻⁶: q = 1+ε (from q_reg = q_exc = 1) → S = (log(1+2ε) − log ε)² = 190.8684; q = 1 exactly → 190.8684 (the two agree to 7 significant digits: 190.868387 vs 190.868360); q = 0.5 → S = 172.1965; q = ε (A.4 corner) → S = (log 2)² = 0.480453. Release at q_reg = 0: q = 0 → S = 0 for every k.

## Gradient
**S18 [P]** With Δ = [log((q+ε)/(k+ε))]₊: ∂S/∂k = −2Δ/(k+ε); ∂²S/∂k² = 2(1 + log((q+ε)/(k+ε)))/(k+ε)² > 0 for k < q; ∂S/∂k = 0 for k ≥ q and is continuous at k = q (App. A.6).
**S19 [N]** At k = 0, q = 1+ε: ∂S/∂k = −2(13.815513)/10⁻⁶ ≈ −2.763×10⁷ (finite but huge).
**S20 [P]** ∇_H S = −(2Δ/(k+ε)) ∇_H k_b, where b is the smaller supply term; at a tie, any element of the convex hull of the two branch gradients (App. A.6). ∇_H(λ_S S) = −a∇_H k with a = (2λ_S/(k+ε))Δ (Eq. 14).
**S21 [P]** Stop-gradient: ∇_Z S = 0 and ∇_φ S = 0 for projector parameters φ; ∇_θ S = J_{Eθ}ᵀ ∇_H S (App. A.6). Tested: test_no_gradient_to_Z.
**S22 [P]** Excitation gradient (Eq. 13), floor inactive: with M = I + γΣ_H/e_H and a_H = tr(Σ_H M⁻¹/e_H)/d_H, ∇_H k_exc = 2γ/(N e_H m_H log(1+γd_H/m_H)) · (H̄M⁻¹ − a_H H), and ⟨H, ∇_H k_exc⟩_F = 0. Checked: sadl_check.py item 4 (finite-difference error 3.3×10⁻⁸); sadl-lite gradcheck on the full S.
**S23 [P] limitation** Exact collapse: if H = 1h₀ᵀ then H̄ = 0, Σ_H = 0, Σ_HZ = 0, so k = 0 and ∇_H k_exc = ∇_H k_tr = 0 for any ε, hence ∇_H S = 0 even though S > 0 (App. A.6). Putting ε inside the logs restores the value of S, not its gradient, at exact collapse. Near collapse (small nonzero per-sample variance) ∇_H S is finite and nonzero. Tested: test_exact_collapse_value_positive_gradient_zero, test_near_collapse_gradient_nonzero_finite.

## Why the penalty must act on H
**S24 [P]** BatchNorm blind spot (Sec 3.1, Eq. 1; not in Appendix A): in training mode BN(HW + 1cᵀW) = BN(HW), so ΔH = 1cᵀ is in the null space of the projector Jacobian J_P, and ⟨∇_H D(Z), 1cᵀ⟩ = 0 for every loss computed from Z. Requires BN directly after the first linear map; a nonlinearity before BN breaks it (sadl_check.py item 1). Tested: test_batchnorm_blind_spot.
**S25 [P]** Proposition 1 (App. A.6, Eq. 15): under 0 < k_exc < min(q, k_tr) and an inactive floor, the flow Ḣ = a∇_H k_exc (a > 0) preserves ‖H‖_F², does not increase ‖μ_H‖, and d/dt log(ν_i/ν_j) ≤ 0 for ν_i ≥ ν_j > 0 (weaker directions grow faster). Checked: sadl_check.py item 5.

## Not proven (empirical only)
**S26 [H]** That adding λ_S S prevents collapse during training (50%→0%, Table 1/14) is an experimental result: control on 3 seeds (10 in the collapse audit), ViT-Tiny, SR at epoch 1 and outcomes judged at epoch 2, joint runs extended to 5–10 epochs (C.1); image runs on ViT-S/8 and ResNet-18, 3–10 seeds, up to 800 epochs (App. H, Table 38). S16–S25 are local properties of the loss; none implies convergence to a non-collapsed solution.
