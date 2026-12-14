"""toy_demo.py - CPU TOY (not a reproduction of any paper result).

Tiny MLP encoder -> H, BatchNorm projector Linear->BN->GELU->Linear -> Z,
synthetic clustered data. The encoder's last bias starts large, so H is
dominated by a shared mean direction. Demand Regularizer D(Z) is a small
variance/covariance loss on Z. We compare D-only (lambda_S = 0) with
D + SADL-lite and report the fraction of H's energy in its batch-mean
direction: mean_frac = N ||mu_H||^2 / ||H||_F^2 (= 1 - f_H in the paper).
Optionally injects a tiny relative perturbation into the encoder backward
(a stand-in for the 1.49e-8 Flash backward difference, paper App. D.2).
"""
from __future__ import annotations

import torch
from torch import nn
import torch.nn.functional as F

from sadl_lite import SADLLite, regularizer_readout


def vc_loss(z):
    std = z.std(dim=0)
    zc = z - z.mean(0)
    cov = zc.T @ zc / max(z.shape[0] - 1, 1)
    off = cov - torch.diag(torch.diagonal(cov))
    return F.relu(1.0 - std).mean() + off.square().sum() / z.shape[1]


def mean_frac(h):
    return float(h.shape[0] * h.mean(0).square().sum() / h.square().sum())


def make_batch(gen, centers, n=256, noise=0.3):
    idx = torch.randint(0, centers.shape[0], (n,), generator=gen)
    return centers[idx] + noise * torch.randn(n, centers.shape[1], generator=gen)


def run(lambda_s=0.01, steps=300, seed=0, perturb=0.0, bias0=5.0, lr=1e-3):
    torch.manual_seed(seed)
    gen = torch.Generator().manual_seed(seed + 1)
    centers = torch.randn(8, 16, generator=gen) * 2
    enc = nn.Sequential(nn.Linear(16, 64), nn.GELU(), nn.Linear(64, 32))
    with torch.no_grad():
        enc[2].bias.fill_(bias0)
    proj = nn.Sequential(nn.Linear(32, 64), nn.BatchNorm1d(64), nn.GELU(), nn.Linear(64, 16))
    sadl = SADLLite(lambda_s=lambda_s)
    opt = torch.optim.Adam(list(enc.parameters()) + list(proj.parameters()), lr=lr)
    d0 = vc_loss(torch.zeros(256, 16))
    x_eval = make_batch(torch.Generator().manual_seed(999), centers)
    with torch.no_grad():
        start = mean_frac(enc(x_eval))
    for _ in range(steps):
        x = make_batch(gen, centers)
        h = enc(x)
        if perturb > 0:
            h.register_hook(lambda g: g + perturb * g.norm() / g.numel() ** 0.5 * torch.randn_like(g))
        z = proj(h)
        d = vc_loss(z)
        loss = d
        if lambda_s > 0:
            loss = loss + sadl(h, z, regularizer_readout(d, d0))["loss"]
        opt.zero_grad()
        loss.backward()
        opt.step()
    with torch.no_grad():
        end = mean_frac(enc(x_eval))
    return {"start_mean_frac": start, "end_mean_frac": end, "bias_norm": float(enc[2].bias.detach().norm())}


if __name__ == "__main__":
    for lam in (0.0, 0.01):
        print(f"lambda_S={lam}:", run(lambda_s=lam))
    print("lambda_S=0.01, perturbed backward 1.49e-8:", run(lambda_s=0.01, perturb=1.49e-8))
