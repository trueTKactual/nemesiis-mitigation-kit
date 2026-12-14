"""sadl_lite.py - a small, paper-faithful reference implementation of the SADL
Supply Regularizer (arXiv:2611.21596v1, Sec. 3, App. A.4/A.6, Algorithm 1).

Differences from the released code (zju3dv/SADL @ 45dc31a), chosen to follow the paper:
  * epsilon is INSIDE the demand logs (Algorithm 1 line 4 / App. A.4):
        q = exp((1-alpha) log(q_reg+eps) + alpha log(q_exc+eps))
          = (q_reg+eps)^(1-alpha) * (q_exc+eps)^alpha
    The release (regularizers.py:777-781, key line 780) deliberately uses
    q_reg^(1-alpha) q_exc^alpha with no inner eps, so q = 0 and S = 0 whenever
    q_reg = 0 (its comment at :772-773). Paper and release disagree here.
  * normalizers follow the paper: m = min(d, N-1) for excitation (Eq. 3) and
    m = min(d_H, d_Z, N-1) for transmission (Eq. 5). The release uses d and
    min(d_H, d_Z) (regularizers.py:402, :234); identical when N-1 >= d.
  * no clamp of the scores to [0, 1] (they are bounded analytically, App. A).

Inputs are 2-D [N, d] sample-major tensors. Flatten [B, T, d] in the same
batch-time order for H and Z before calling (paper App. B).
Capacities here are second-order scores, NOT mutual information.
"""
from __future__ import annotations

import math

import torch
from torch import nn


def _center_cov(u: torch.Tensor):
    n = u.shape[0]
    ub = u - u.mean(dim=0, keepdim=True)
    return ub, ub.T @ ub / n


def excitation(u: torch.Tensor, gamma: float = 9.0, eps: float = 1e-6) -> torch.Tensor:
    """F_exc(U), Eq. (2)-(3): log det(I + gamma Sigma_U / e_U) / (m log(1 + gamma d / m))."""
    n, d = u.shape
    if n < 2:
        raise ValueError("excitation needs N >= 2")
    _, cov = _center_cov(u)
    e = u.square().mean().clamp_min(eps)            # e_U = max(||U||_F^2/(N d), eps)
    m = min(d, n - 1)
    eye = torch.eye(d, dtype=u.dtype, device=u.device)
    logdet = torch.linalg.slogdet(eye + gamma * cov / e)[1]
    return logdet / (m * math.log1p(gamma * d / m))


def _whitened_cross(h, z, rho, eps):
    """K = A_H^{-1/2} Sigma_HZ A_Z^{-1/2}, via Cholesky (same singular values, App. B)."""
    n = h.shape[0]
    hb, ch = _center_cov(h)
    zb, cz = _center_cov(z)
    chz = hb.T @ zb / n
    tau_h = (torch.diagonal(ch).mean()).clamp_min(eps)   # kept on the autograd path (Sec. 3.2)
    tau_z = (torch.diagonal(cz).mean()).clamp_min(eps)
    ah = ch + rho * tau_h * torch.eye(h.shape[1], dtype=h.dtype, device=h.device)
    az = cz + rho * tau_z * torch.eye(z.shape[1], dtype=z.dtype, device=z.device)
    lh = torch.linalg.cholesky(ah)
    lz = torch.linalg.cholesky(az)
    left = torch.linalg.solve_triangular(lh, chz, upper=False)
    return torch.linalg.solve_triangular(lz, left.T, upper=False).T


def transmission_singular_values(h, z, rho: float = 1e-3, eps: float = 1e-6):
    """Regularized canonical correlations s_i (App. A: 0 <= s_i < 1)."""
    return torch.linalg.svdvals(_whitened_cross(h, z, rho, eps))


def transmission(h, z, gamma: float = 9.0, rho: float = 1e-3, eps: float = 1e-6):
    """F_tr(H, Z), Eq. (4)-(5): sum_i log(1+gamma s_i^2) / (m log(1+gamma)), m=min(dH,dZ,N-1)."""
    k = _whitened_cross(h, z, rho, eps)
    gram = k @ k.T if k.shape[0] <= k.shape[1] else k.T @ k
    eye = torch.eye(gram.shape[0], dtype=gram.dtype, device=gram.device)
    logdet = torch.linalg.slogdet(eye + gamma * gram)[1]
    m = min(h.shape[1], z.shape[1], h.shape[0] - 1)
    return logdet / (m * math.log1p(gamma))


def regularizer_readout(d_z: torch.Tensor, d_zero: torch.Tensor) -> torch.Tensor:
    """F_reg(Z) = clip(1 - D(Z)/D(0), 0, 1), Eq. (6). Detached (it is a demand reference)."""
    return (1.0 - d_z.detach() / d_zero.detach()).clamp(0.0, 1.0)


def demand(q_reg, q_exc, alpha: float = 0.5, eps: float = 1e-6) -> torch.Tensor:
    """Corrected demand (Algorithm 1 line 4): (q_reg+eps)^(1-alpha) (q_exc+eps)^alpha, detached."""
    q_exc = q_exc.detach()
    q_reg = torch.as_tensor(q_reg).detach().to(dtype=q_exc.dtype, device=q_exc.device)
    return torch.exp((1 - alpha) * torch.log(q_reg + eps) + alpha * torch.log(q_exc + eps))


def supply_penalty(q: torch.Tensor, k: torch.Tensor, eps: float = 1e-6) -> torch.Tensor:
    """S = [log(q+eps) - log(k+eps)]_+^2, Eq. (9)."""
    return torch.relu(torch.log(q + eps) - torch.log(k + eps)).square()


class SADLLite(nn.Module):
    """lambda_S * S(H, sg(Z)) with the corrected (paper) epsilon placement. No parameters.

    forward(h, z, q_reg) -> dict with 'loss' (= lambda_S * S) and diagnostics.
    q_reg is F_reg(sg(Z)) from your Demand Regularizer (use regularizer_readout).
    Gradient flows only to h: z and the demand q are detached.
    """

    def __init__(self, gamma=9.0, rho=1e-3, eps=1e-6, alpha=0.5, lambda_s=0.01):
        super().__init__()
        if not (gamma > 0 and 0 < rho < 1 and eps > 0 and 0 <= alpha <= 1 and lambda_s >= 0):
            raise ValueError("invalid SADL-lite hyperparameters")
        self.gamma, self.rho, self.eps, self.alpha, self.lambda_s = gamma, rho, eps, alpha, lambda_s

    def forward(self, h: torch.Tensor, z: torch.Tensor, q_reg) -> dict:
        z = z.detach()                                     # sg(Z)
        q_exc = excitation(z, self.gamma, self.eps).detach()
        q = demand(q_reg, q_exc, self.alpha, self.eps)     # detached demand
        k_exc = excitation(h, self.gamma, self.eps)
        k_tr = transmission(h, z, self.gamma, self.rho, self.eps)
        k = torch.minimum(k_exc, k_tr)
        s = supply_penalty(q, k, self.eps)
        return {"loss": self.lambda_s * s, "S": s, "q": q, "q_exc": q_exc,
                "k": k, "k_exc": k_exc, "k_tr": k_tr, "active": (k < q)}
