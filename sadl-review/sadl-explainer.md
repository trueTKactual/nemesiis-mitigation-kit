# SADL in plain English (one page)
Paper: arXiv:2611.21596v1. arXiv is a public site for research papers that have not been peer reviewed yet. The paper is under review at ICLR 2027, a machine-learning conference (Submission #11585), and has not been accepted. Code: github.com/zju3dv/SADL.

## The problem: representation collapse
A neural network is a program that learns from examples. It turns each input (say, a camera frame) into a list of numbers called a *representation*. The part that does this is the *encoder*, and its output is called **H**. Training can go wrong in a way called **collapse**: every input gets turned into nearly the same list of numbers. When that happens, the robot can't tell one situation from another.

## The blind spot
Many systems add a small second network after the encoder, called a *projector*. Its output, **Z**, is what the safety checks look at. The main check is the *Demand Regularizer*, a penalty added during training that keeps Z spread out. Some projectors contain *BatchNorm*, a layer that subtracts the average of each batch (the group of inputs processed together). Then anything in H that is the same for every input is erased before it reaches Z. The checks on Z can't see that shared part, so they can't push back on it. H can fill up with one shared, useless direction (a pattern every input has in common) while Z still looks healthy. This part is proven mathematically (paper Section 3.1).

## Demand vs. supply
SADL adds one check directly on H. It compares two scores, each running from 0 to 1.
- **Demand** (q): how much variety the output side needs right now. It blends two things: how well the Demand Regularizer is satisfied, and how spread out Z is.
- **Supply** (k): how much variety the encoder actually provides. It is the lower of two scores: *excitation* (how much H changes from one input to the next, compared with its total size) and *transmission* (how much of that variety lines up with Z).

Both are rough measures of spread. They are not true measures of information.

## The one-sided penalty
If supply is below demand, SADL adds a penalty that grows as the gap widens. The gap is measured on a log scale, which compares ratios instead of plain differences. If supply meets or beats demand, the penalty is exactly zero and SADL does nothing. Demand and Z are held fixed, so the push goes only into the encoder, which gets around the blind spot.

## What we corrected
- The paper and the released code disagree on where to put a tiny constant (ε, the Greek letter epsilon). The code places it on purpose so the penalty switches off when the output check is at its worst. The paper keeps the penalty on. Our version follows the paper.
- **Limitation:** if every input gives *exactly* the same H, the penalty still has a value, but it gives no direction to push in (its slope, or gradient, is zero). It can only help while some difference between inputs is left (paper Appendix A.6).
- The paper's collapse counts come from runs that used one way of computing *attention* (the step in this kind of network that decides which parts of the input to focus on), called "Flash." Flash sets off the first tiny numerical drift. With the other way, "MATH," the baselines (the methods SADL is compared against) don't collapse but still degrade, and SADL still leads by the paper's numbers.
- Several training settings in the released code differ from the paper's. The README (the code's front-page description) reports results on ImageNet-100, a standard image dataset, and those results are not in the paper.

## Proven / Shown only empirically / Untested
**Proven** (paper Section 3.1 for the blind spot; Appendix A for the rest; checked numerically by our team): the BatchNorm blind spot; both scores stay between 0 and 1; the slope (gradient) formula; and Proposition 1, which says the push strengthens weak directions (patterns where H varies little) faster than strong ones, without changing H's total size.

**Shown only empirically** (the paper's experiments, which we did not rerun): that SADL prevents collapse; the 50%→0% collapse figure; the gains in effective rank (roughly, how many independent patterns H really uses) and in prediction loss (how far off the model's predictions are); the success rates; the image results; the rescue of collapsed checkpoints (saved copies of a model partway through training). These rest on small experiments: on 3 seeds for control (10 for the collapse test) and 3–10 for images, on small models (ViT-Tiny for control; ViT-S/8 and ResNet-18 for images), and on short control runs (success judged at epochs 1–2, joint runs extended to 5–10), with image runs up to 800 epochs. A seed is one separate training run; an epoch is one full pass through the training data; a joint run trains one model on several tasks.

**Untested:** projectors without BatchNorm (Sec 5); larger models than ViT-S and ResNet-18; control training beyond 10 epochs; all of the README's ImageNet-100 claims.

Our demo (sadl-lite/), which runs on an ordinary computer processor (CPU), is a toy, not a reproduction of any paper result.
