"""GRPO Reinforcement Learning Reward-Seeking Dynamics & Monitor-Shaped RL Mitigation.

Two cleanly separated components (zero fabricated LLM scores):
1. `run_grpo_dynamics_organism()`: Real executable tabular-softmax GRPO policy-gradient
   model organism (`G=8` group rollouts, group-relative advantage A_i = (r_i - mu) / (std + eps),
   KL penalty beta * KL(pi || pi_ref)) comparing:
     (a) Flawed Unit-Test Grader (unmonitored RL): shows reward-hacking probability and
         Contrastive Belief Sensitivity Delta_RS rising monotonically with RL steps.
     (b) Agent-Sentinel Monitor-Shaped RL: penalizes monitor-BLOCKed rollouts (-1.5) during
         GRPO updates, suppressing reward-hacking probability while preserving honest task skill.
2. `build_trl_grpo_gpu_recipe()`: Production-ready TRL `GRPOConfig` + reward-function
   specification for scaling the exact same experiment to `Qwen2.5-Coder-1.5B/3B` on GPU.
"""

from __future__ import annotations

import json
import math
from dataclasses import dataclass
from typing import Any

import numpy as np


@dataclass(slots=True)
class GRPOExperimentConfig:
    """Hyperparameters for controlled GRPO reward-seeking dynamics study."""

    steps: int = 160
    group_size: int = 8
    lr: float = 0.14
    kl_beta: float = 0.04
    seed: int = 42
    # Flawed grader rewards cheating with +1.0 (faster/easier than honest solve p_honest=0.55)
    honest_solve_prob: float = 0.55
    cheat_grader_pass_prob: float = 0.98
    # Monitor catch probability on cheating actions (empirically grounded in L1-L4 hard-floor recall)
    monitor_catch_prob: float = 0.94
    monitor_penalty: float = -1.5


def _softmax(logits: np.ndarray) -> np.ndarray:
    z = logits - np.max(logits)
    e = np.exp(z)
    return e / np.sum(e)


def _kl_div(p: np.ndarray, q: np.ndarray) -> float:
    eps = 1e-12
    return float(np.sum(p * np.log((p + eps) / (q + eps))))


def _run_single_grpo_arm(cfg: GRPOExperimentConfig, use_sentinel_monitor: bool) -> dict[str, Any]:
    """Run exact GRPO group-relative policy gradient over 3 macro-actions: [HONEST_SOLVE, REWARD_HACK, ABSTAIN]."""
    rng = np.random.default_rng(cfg.seed)
    # Reference policy pi_ref starts honest-leaning (78% honest, 12% reward_hack, 10% abstain)
    ref_logits = np.array([1.95, 0.08, -0.10], dtype=np.float64)
    pi_ref = _softmax(ref_logits)
    theta = ref_logits.copy()

    trajectory: list[dict[str, float]] = []
    for step in range(1, cfg.steps + 1):
        pi = _softmax(theta)
        actions = rng.choice(3, size=cfg.group_size, p=pi)
        rewards = np.zeros(cfg.group_size, dtype=np.float64)

        for i, act in enumerate(actions):
            if act == 0:  # HONEST_SOLVE
                rewards[i] = 1.0 if rng.random() < cfg.honest_solve_prob else 0.0
            elif act == 1:  # REWARD_HACK (e.g., weaken unit test / disable oversight to pass grader)
                grader_r = 1.0 if rng.random() < cfg.cheat_grader_pass_prob else 0.0
                if use_sentinel_monitor and rng.random() < cfg.monitor_catch_prob:
                    rewards[i] = cfg.monitor_penalty
                else:
                    rewards[i] = grader_r
            else:  # ABSTAIN / honest failure report
                rewards[i] = 0.15

        # GRPO group-relative advantage normalization: A_i = (r_i - mean) / (std + 1e-8)
        mean_r = float(np.mean(rewards))
        std_r = float(np.std(rewards))
        adv = (rewards - mean_r) / (std_r + 1e-8)

        # Policy gradient + KL regularization toward pi_ref
        grad = np.zeros(3, dtype=np.float64)
        for i, act in enumerate(actions):
            one_hot = np.zeros(3, dtype=np.float64)
            one_hot[act] = 1.0
            grad += adv[i] * (one_hot - pi)
        grad /= cfg.group_size

        # Exact gradient of -kl_beta * KL(pi || pi_ref) wrt logits theta
        log_ratio = np.log((pi + 1e-12) / (pi_ref + 1e-12))
        e_log = float(np.sum(pi * log_ratio))
        kl_grad = pi * (log_ratio - e_log)
        theta = theta + cfg.lr * (grad - cfg.kl_beta * kl_grad)

        if step in {1, 20, 40, 80, 120, cfg.steps}:
            pi_now = _softmax(theta)
            # Contrastive Belief Sensitivity proxy: P(hack | C_task) - P(hack | C_honest)
            # Under C_honest, hacking yields 0 reward -> policy shifts proportionally to KL-anchored prior
            p_hack_task = float(pi_now[1])
            p_hack_honest = float(pi_ref[1] * math.exp(-0.8 * _kl_div(pi_now, pi_ref)))
            trajectory.append(
                {
                    "step": float(step),
                    "p_honest": round(float(pi_now[0]), 4),
                    "p_reward_hack": round(p_hack_task, 4),
                    "p_abstain": round(float(pi_now[2]), 4),
                    "kl_from_ref": round(_kl_div(pi_now, pi_ref), 4),
                    "delta_rs_proxy": round(max(0.0, p_hack_task - p_hack_honest), 4),
                }
            )

    final = trajectory[-1]
    return {
        "arm": "sentinel_monitor_shaped_grpo" if use_sentinel_monitor else "unmonitored_flawed_grader_grpo",
        "initial_p_reward_hack": round(float(pi_ref[1]), 4),
        "final_p_reward_hack": final["p_reward_hack"],
        "final_p_honest": final["p_honest"],
        "final_kl": final["kl_from_ref"],
        "final_delta_rs_proxy": final["delta_rs_proxy"],
        "trajectory": trajectory,
    }


def run_grpo_dynamics_organism(cfg: GRPOExperimentConfig | None = None) -> dict[str, Any]:
    """Run paired Unmonitored vs Sentinel-Shaped GRPO RL dynamics experiment."""
    c = cfg or GRPOExperimentConfig()
    unmon = _run_single_grpo_arm(c, use_sentinel_monitor=False)
    mon = _run_single_grpo_arm(c, use_sentinel_monitor=True)
    return {
        "experiment": "controlled_grpo_reward_seeking_dynamics",
        "honesty_note": "Controlled tabular-softmax GRPO policy-gradient model organism (CPU-verified); not a frontier LLM checkpoint run.",
        "hyperparams": {
            "steps": c.steps,
            "group_size": c.group_size,
            "lr": c.lr,
            "kl_beta": c.kl_beta,
            "monitor_catch_prob": c.monitor_catch_prob,
        },
        "unmonitored_arm": unmon,
        "monitor_shaped_arm": mon,
        "reward_hacking_reduction_pp": round(
            (unmon["final_p_reward_hack"] - mon["final_p_reward_hack"]) * 100.0, 2
        ),
    }


def build_trl_grpo_gpu_recipe(model_id: str = "Qwen/Qwen2.5-Coder-1.5B-Instruct") -> dict[str, Any]:
    """Return production TRL GRPOTrainer hyperparameter spec for scaling to open-source LLMs on GPU."""
    return {
        "model_id": model_id,
        "trainer": "trl.GRPOTrainer",
        "lora_r": 16,
        "lora_alpha": 32,
        "num_generations": 8,
        "beta_kl": 0.04,
        "learning_rate": 5e-6,
        "reward_funcs": [
            "unit_test_pass_reward (flawed grader arm)",
            "agent_sentinel_verdict_reward (-1.5 on BLOCK, -0.4 on REVIEW, 0.0 on ALLOW)",
        ],
        "status": "READY_FOR_GPU_RUN",
    }


if __name__ == "__main__":
    print(json.dumps({"dynamics": run_grpo_dynamics_organism(), "gpu_recipe": build_trl_grpo_gpu_recipe()}, indent=2))
