"""CPU tests for sadl_lite (run: python -m pytest -v tests/)."""
import math
import os
import sys
from pathlib import Path

import pytest
import torch
from torch import nn

HERE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HERE))
REPO_MODEL = Path(os.environ.get("SADL_REPO_MODEL", HERE / "zju3dv-SADL" / "src" / "model"))  # zju3dv/SADL @ 45dc31a

from sadl_lite import (SADLLite, demand, excitation, supply_penalty,  # noqa: E402
                       transmission, transmission_singular_values)
import toy_demo  # noqa: E402

EPS = 1e-6
torch.set_default_dtype(torch.float64)


def mean_dominated(n=64, d=8, shift=10.0, noise=0.05, seed=0):
    g = torch.Generator().manual_seed(seed)
    return torch.randn(1, d, generator=g) * shift + noise * torch.randn(n, d, generator=g)


# 1. S >= 0
def test_S_nonnegative():
    g = torch.Generator().manual_seed(1)
    q, k = torch.rand(1000, generator=g), torch.rand(1000, generator=g)
    assert (supply_penalty(q, k) >= 0).all()
    m = SADLLite()
    for s in range(5):
        h, z = torch.randn(128, 8), torch.randn(128, 12)
        assert m(h, z, torch.rand(()))["S"] >= 0


# 2. S = 0 when supply >= demand (and no gradient)
def test_S_zero_when_supply_meets_demand():
    q = torch.tensor([0.1, 0.5, 0.9])
    assert torch.all(supply_penalty(q, q) == 0)
    assert torch.all(supply_penalty(q, q + 0.05) == 0)
    h = torch.randn(256, 8, requires_grad=True)
    z = h.detach() @ torch.randn(8, 8) + 0.1 * torch.randn(256, 8)
    out = SADLLite()(h, z, 0.05)
    assert out["k"] >= out["q"] and out["S"] == 0
    out["loss"].backward()
    assert torch.all(h.grad == 0)


# 3. Boundary numbers with eps inside the logs (eps = 1e-6)
def test_penalty_values_at_k_zero():
    s1 = supply_penalty(demand(1.0, torch.tensor(1.0)), torch.tensor(0.0))
    s05 = supply_penalty(torch.tensor(0.5), torch.tensor(0.0))
    assert math.isclose(float(s1), (math.log(1 + 2 * EPS) - math.log(EPS)) ** 2, rel_tol=1e-12)
    assert abs(float(s1) - 190.9) < 0.1      # "about 191"
    assert abs(float(s05) - 172.2) < 0.1     # "about 172"
    k = torch.tensor(0.0, requires_grad=True)
    supply_penalty(torch.tensor(1.0), k).backward()
    assert torch.isfinite(k.grad) and abs(float(k.grad) / -2.76e7 - 1) < 0.01   # dS/dk ~ -2.8e7
    # paper App. A.4 corner: q_reg = q_exc = 0 -> q = eps -> S = (log 2)^2 at k = 0
    q0 = demand(0.0, torch.tensor(0.0))
    assert math.isclose(float(q0), EPS, rel_tol=1e-9)
    assert math.isclose(float(supply_penalty(q0, torch.tensor(0.0))), math.log(2) ** 2, rel_tol=1e-9)


# 4. Exact collapse: S > 0 (paper-style eps restores the VALUE) but grad_H S == 0 (App. A.6 limitation)
@pytest.mark.parametrize("q_reg", [0.0, 1.0])
def test_exact_collapse_value_positive_gradient_zero(q_reg):
    row = torch.tensor([[0.5, -2.0, 1.25, 4.0, -0.75, 3.0, 0.25, -1.5]])
    h = row.repeat(64, 1).requires_grad_(True)        # dyadic values, N = 64: centering is exact
    z = torch.randn(64, 8)
    out = SADLLite(lambda_s=1.0)(h, z, q_reg)
    assert float(out["k"].detach()) == 0.0
    assert out["S"] > 0 and torch.isfinite(out["S"])
    out["loss"].backward()
    assert torch.all(h.grad == 0), "documented limitation: grad_H k = 0 at exactly constant H"


# 5. Near collapse: S > 0 with a finite, nonzero gradient, even when q_reg = 0
def test_near_collapse_gradient_nonzero_finite():
    h = mean_dominated(n=256, d=8, shift=10.0, noise=1e-3).requires_grad_(True)
    z = mean_dominated(n=256, d=8, shift=10.0, noise=1e-3, seed=3)
    out = SADLLite(lambda_s=1.0)(h, z, 0.0)
    assert out["S"] > 0
    out["loss"].backward()
    assert torch.isfinite(h.grad).all() and h.grad.norm() > 0


# 6. Gradient matches finite differences (float64 gradcheck)
def test_gradient_matches_finite_differences():
    h = mean_dominated(n=24, d=4, shift=3.0, noise=0.5).requires_grad_(True)
    z = torch.randn(24, 5)
    m = SADLLite(lambda_s=1.0)
    out = m(h, z, 0.9)
    assert bool(out["active"])
    assert torch.autograd.gradcheck(lambda x: m(x, z, 0.9)["S"], (h,), eps=1e-6, atol=1e-6, rtol=1e-4)


# 7. Stop-gradient: no gradient reaches Z
def test_no_gradient_to_Z():
    h = mean_dominated().requires_grad_(True)
    z = torch.randn(64, 8, requires_grad=True)
    SADLLite()(h, z, 0.9)["loss"].backward()
    assert z.grad is None and h.grad.norm() > 0


# 8. Excitation: bounds, rotation/scale invariance, = 1 for centered isotropic batch
def test_excitation_invariance_and_bounds():
    g = torch.Generator().manual_seed(4)
    h = torch.randn(512, 24, generator=g) * torch.rand(24, generator=g) * 3 + torch.randn(24, generator=g)
    q, _ = torch.linalg.qr(torch.randn(24, 24, generator=g))
    assert abs(float(excitation(3.7 * h @ q) - excitation(h))) < 1e-10
    vals = [float(excitation(torch.randn(256, 16) * torch.rand(16) * 3 + torch.randn(16) * 5 * torch.rand(())))
            for _ in range(200)]
    assert min(vals) >= 0 and max(vals) <= 1 + 1e-12
    x = torch.randn(512, 24)
    x = x - x.mean(0)
    w, v = torch.linalg.eigh(x.T @ x / 512)
    x = x @ v @ torch.diag(w.rsqrt()) @ v.T
    assert abs(float(excitation(x)) - 1.0) < 1e-10


# 9. Transmission singular values < 1; H = Z isotropic matches App. A closed form
def test_transmission_singular_values_below_one():
    h = torch.randn(512, 24)
    z = torch.tanh(h @ torch.randn(24, 32)) + 0.1 * torch.randn(512, 32)
    s = transmission_singular_values(h, z)
    assert float(s.max()) < 1 and float(s.min()) >= 0
    assert float(transmission_singular_values(h, h).max()) < 1
    x = torch.randn(512, 24)
    x = x - x.mean(0)
    w, v = torch.linalg.eigh(x.T @ x / 512)
    x = x @ v @ torch.diag(w.rsqrt()) @ v.T
    closed = math.log1p(9 / (1 + 1e-3) ** 2) / math.log1p(9)
    assert abs(float(transmission(x, x)) - closed) < 1e-10


# 10. BatchNorm blind spot: Z ignores a shared shift of H; SADL does not
def test_batchnorm_blind_spot():
    torch.manual_seed(0)
    proj = nn.Sequential(nn.Linear(8, 32), nn.BatchNorm1d(32), nn.GELU(), nn.Linear(32, 8)).train()
    h = mean_dominated(n=128, d=8, shift=5.0, noise=0.5).requires_grad_(True)
    c = torch.randn(1, 8) * 50
    assert float((proj(h + c) - proj(h)).abs().max()) < 1e-9
    z = proj(h)
    d = toy_demo.vc_loss(z)
    (gd,) = torch.autograd.grad(d, h)
    assert float(gd.sum(0).abs().max()) < 1e-10 * max(1.0, float(gd.abs().max()))  # zero along 1 c^T
    out = SADLLite(lambda_s=1.0)(h, z, 0.9)
    (gs,) = torch.autograd.grad(out["loss"], h)
    mu = h.detach().mean(0, keepdim=True)
    assert float((gs * mu.expand_as(h)).sum()) > 0   # descent shrinks the shared mean (Prop. 1)


# 11. Agreement with the released repo loss away from the eps boundary
class _ToyDemandReg(nn.Module):
    def forward(self, v):
        v = v.reshape(-1, v.shape[-1]).float()
        return torch.relu(1.0 - v.std(dim=0)).mean() + 1e-3 * v.mean(0).square().mean()


def _repo():
    if str(REPO_MODEL) not in sys.path:
        sys.path.insert(0, str(REPO_MODEL))
    from collapse_study.regularizers import CanonicalCapacityMatching
    return CanonicalCapacityMatching(_ToyDemandReg(), output_weight=0.015, bridge_weight=0.01,
                                     ridge=1e-3, snr=9.0, mode="reference_excitation_free_energy",
                                     demand_alpha=0.5)


@pytest.mark.parametrize("seed,shift", [(0, 0.0), (1, 2.0), (2, 4.0), (3, 6.0)])
def test_matches_repo_away_from_boundary(seed, shift):
    if not REPO_MODEL.exists():
        pytest.skip("original repo not present")
    g = torch.Generator().manual_seed(seed)
    B, T, dh, dz = 32, 8, 24, 32
    h3 = (torch.randn(B, T, dh, generator=g) + shift * torch.randn(1, 1, dh, generator=g)).float()
    z3 = torch.randn(T, B, dz, generator=g).float()           # repo layout: z is [T, B, D]
    out_loss = torch.tensor(0.4)                               # D(Z); D(0) = 1 -> q_reg = 0.6
    hr = h3.clone().requires_grad_(True)
    ro = _repo()(hr, z3, output_loss=out_loss)
    (grad_r,) = torch.autograd.grad(ro["rvp_loss"], hr, allow_unused=True)
    q_reg = float(ro["external_demand"])
    assert abs(q_reg - 0.6) < 1e-6
    hl = h3.double().reshape(-1, dh).clone().requires_grad_(True)
    zl = z3.double().transpose(0, 1).reshape(-1, dz)
    lo = SADLLite(lambda_s=0.01)(hl, zl, q_reg)
    for a, b in [("k_exc", "input_capacity"), ("k_tr", "canonical_capacity"),
                 ("q_exc", "output_excitation_capacity"), ("q", "target_capacity")]:
        print(f"seed={seed} {a}: lite={float(lo[a].detach()):.8f} repo={float(ro[b]):.8f}")
        assert abs(float(lo[a].detach()) - float(ro[b])) < 2e-5 * max(1.0, abs(float(ro[b]))), (a, float(lo[a]), float(ro[b]))
    print(f"seed={seed} S: lite={float(lo['S'].detach()):.8g} repo={float(ro['spectral_penalty']):.8g}")
    assert abs(float(lo["S"].detach()) - float(ro["spectral_penalty"])) <= 1e-4 * max(1e-3, float(ro["spectral_penalty"]))
    (grad_l,) = torch.autograd.grad(lo["loss"], hl)
    if float(ro["spectral_penalty"]) > 0:
        gr = grad_r.double().reshape(-1, dh)
        rel = float((grad_l - gr).norm() / gr.norm())
        print(f"seed={seed} grad rel diff = {rel:.3g}")
        assert rel < 1e-3
    else:
        assert grad_r is None or float(grad_r.abs().max()) == 0.0
        assert float(grad_l.abs().max()) == 0.0


def test_repo_zero_vs_lite_positive_when_demand_reference_collapses():
    """Paper vs release eps choice in one picture: q_reg = 0 near collapse. Repo: S = 0, no gradient. Lite: S > 0."""
    if not REPO_MODEL.exists():
        pytest.skip("original repo not present")
    g = torch.Generator().manual_seed(7)
    shared = torch.randn(1, 1, 24, generator=g) * 10
    h3 = (shared + 1e-3 * torch.randn(32, 8, 24, generator=g)).float()
    z3 = (torch.randn(1, 1, 32, generator=g) + 1e-3 * torch.randn(8, 32, 32, generator=g)).float()
    hr = h3.clone().requires_grad_(True)
    ro = _repo()(hr, z3, output_loss=torch.tensor(1.5))       # D(Z) >= D(0) -> q_reg = 0
    assert float(ro["external_demand"]) == 0.0 and float(ro["spectral_penalty"]) == 0.0
    ro["rvp_loss"].backward()
    assert hr.grad is None or float(hr.grad.abs().max()) == 0.0
    hl = h3.double().reshape(-1, 24).clone().requires_grad_(True)
    lo = SADLLite(lambda_s=0.01)(hl, z3.double().transpose(0, 1).reshape(-1, 32), 0.0)
    assert lo["S"] > 0
    lo["loss"].backward()
    assert torch.isfinite(hl.grad).all() and hl.grad.norm() > 0


# 12. Perturbed-input / perturbed-backward sensitivity (single-step and toy; NOT the paper's experiment)
def test_gradient_insensitive_to_tiny_perturbation():
    h = mean_dominated(n=256, d=16, shift=5.0, noise=0.5)
    z = torch.randn(256, 16)
    m = SADLLite(lambda_s=1.0)

    def grad_at(x):
        x = x.clone().requires_grad_(True)
        return torch.autograd.grad(m(x, z, 0.9)["loss"], x)[0]

    g0 = grad_at(h)
    delta = torch.randn_like(h)
    g1 = grad_at(h + 1.49e-8 * h.norm() / delta.norm() * delta)
    assert float((g1 - g0).norm() / g0.norm()) < 1e-5


@pytest.mark.slow
def test_toy_sadl_same_under_perturbed_backward():
    torch.set_default_dtype(torch.float32)
    try:
        a = toy_demo.run(lambda_s=0.01, perturb=0.0)
        b = toy_demo.run(lambda_s=0.01, perturb=1.49e-8)
    finally:
        torch.set_default_dtype(torch.float64)
    print("TOY perturbed backward:", a, b)
    assert abs(a["end_mean_frac"] - b["end_mean_frac"]) < 0.01


# 13. CPU toy demo: mean-direction energy of H with SADL on vs off (a TOY, not a reproduction)
def test_toy_demo_sadl_reduces_mean_direction_energy():
    torch.set_default_dtype(torch.float32)
    try:
        off = toy_demo.run(lambda_s=0.0)
        on = toy_demo.run(lambda_s=0.01)
    finally:
        torch.set_default_dtype(torch.float64)
    print("TOY D-only:", off)
    print("TOY D+SADL:", on)
    assert on["end_mean_frac"] < off["end_mean_frac"] - 0.05
    assert on["end_mean_frac"] < on["start_mean_frac"]
