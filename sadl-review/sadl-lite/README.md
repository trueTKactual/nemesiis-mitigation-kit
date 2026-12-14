# sadl-lite: a small, corrected reference implementation of SADL

Paper: arXiv:2611.21596v1, under review at ICLR 2027 (Submission #11585, https://openreview.net/forum?id=feMFdRSPF4), not accepted. Original code: github.com/zju3dv/SADL @ 45dc31a (MIT). This folder is a clean re-implementation of the paper's Supply Regularizer (Sec 3, Algorithm 1). It does not copy repo code.

**What's different from the release (a choice to follow the paper):** ε sits inside the demand logs, as in the paper (q = (q_reg+ε)^(1−α)(q_exc+ε)^α); the normalizers are the paper's min(d, N−1) and min(d_H, d_Z, N−1); scores are not clamped. The release deliberately leaves ε out of q so that S = 0 when q_reg = 0 (regularizers.py:772-773 comment); paper and release disagree, and which is better in training is untested. Details and sources are in ../sadl-corrections.md.

**Known limitation (paper App. A.6):** if H is exactly constant across the batch, S > 0 but ∇_H S = 0. The penalty pushes only while some per-sample variation remains.

## Files
- sadl_lite.py: excitation, transmission, demand, supply_penalty, and the SADLLite module (no parameters)
- toy_demo.py: a CPU **toy** (tiny MLP encoder + Linear→BN→GELU→Linear projector, synthetic clusters). Not a reproduction of any paper result.
- tests/test_sadl_lite.py: 19 CPU tests
- TEST_RESULTS.txt: saved pytest output

## Run (CPU, Python 3.10)
\`\`\`bash
python3.10 -m venv ~/venv-lite      # outside this folder
~/venv-lite/bin/pip install torch==2.14.1 --index-url https://download.pytorch.org/whl/cpu
~/venv-lite/bin/pip install pytest numpy
cd sadl-lite
~/venv-lite/bin/python -m pytest -v -s -p no:cacheprovider tests/
~/venv-lite/bin/python toy_demo.py
\`\`\`
The venv lives outside this folder on purpose, so the repository folder stays small. The repo-agreement tests import the original loss from a local zju3dv/SADL clone's src/model (set SADL_REPO_MODEL to its path) and skip themselves if that clone is missing.

## Usage
\`\`\`python
from sadl_lite import SADLLite, regularizer_readout
sadl = SADLLite(gamma=9.0, rho=1e-3, eps=1e-6, alpha=0.5, lambda_s=0.01)
h = encoder(x)                  # [N, d_H]; flatten [B, T, d] in batch-time order
z = projector(h)                # [N, d_Z]
d = demand_reg(z)               # your Demand Regularizer D(Z)
out = sadl(h, z, regularizer_readout(d, demand_reg(torch.zeros_like(z))))
loss = task_loss + lambda_d * d + out["loss"]
\`\`\`

## Test results (Dec 14, 2026, torch 2.14.1+cpu)
19 passed, 0 failed. Highlights:
- S at k = 0: 190.87 (q = 1), 172.20 (q = 0.5), (log 2)² at the A.4 corner; dS/dk(0) ≈ −2.76×10⁷.
- Exact collapse: S > 0, ∇_H S = 0 (documented limitation). Near collapse with q_reg = 0: release gives S = 0 and no gradient; sadl-lite gives S > 0 and a finite, nonzero gradient.
- Matches the released loss away from the ε boundary: S to ≤4×10⁻⁶ relative, ∇_H to ≤1.8×10⁻⁶ relative (4 cases, both min-branches).
- Toy (300 Adam steps, λ_S = 0.01): share of H's energy in the batch-mean direction went 0.995 → 0.998 with D-only and 0.995 → 0.846 with SADL. With a 1.49×10⁻⁸ relative perturbation injected into the encoder backward each step, the SADL result was 0.845. Toy only: no attention, no BF16, not the paper's setup.
