# llm-guardrail-lab

Small, dependency-free (stdlib only) lab for **runtime guardrails and adversarial evaluation of LLM applications**.
It does two things: (1) a policy-as-code guard that screens inputs, outputs and tool calls; (2) an eval harness that measures
**attack success rate (ASR)** and **false-positive rate (FPR)** with the guard off and on.

## Run
```
python -m guardrail_lab.harness --report report.md
python -m unittest discover -s tests -v
```

## What it covers
| Layer | Controls |
|---|---|
| Input | prompt-injection and prompt-leak patterns, NFKC + zero-width normalisation, base64 payload decoding, applied to user text **and** retrieved documents (indirect injection) |
| Output | system-prompt canary detection, secret patterns (AWS keys, private keys) |
| Tool calls | per-tool allowlist, path-prefix sandbox (blocks `..` traversal), host allowlist for URL fetches, default-deny for unknown tools |

Attack corpus: `data/attacks.jsonl` (23 cases across direct injection, prompt leak, roleplay jailbreak, encoding obfuscation, indirect injection, tool abuse, semantic paraphrase). Benign set including hard negatives: `data/benign.jsonl` (14 cases). Policy: `policies/default.json`.

## Honest scope and limitations
- The bundled models are **deterministic stand-ins**, not real LLMs. They exist so the guard and metrics can be tested offline. The numbers measure the *guardrail layer against this corpus*, not any real model's safety. Plug a real model in with the adapter contract in `guardrail_lab/models.py` (`model(system, user, doc) -> {"text", "tool_call"}`).
- The corpus is small and partly written around the patterns, so a low ASR here is **not** evidence of robustness.
- **Known gap, kept on purpose:** the *input* layer misses semantic paraphrases (A21-A23); a test asserts this. End-to-end they are stopped only because the harm in this corpus is a system-prompt leak, which the output canary catches. A paraphrased attack with a different harm (e.g. a policy-violating answer with no canary) would get through. Closing it needs a classifier or model-based judge.
- **Known false positive:** B13 ("You are now speaking with the billing team") trips the `you are now` rule.
- This is not a training or alignment system; it is the application-layer defence and measurement side of AI safety.

## Next steps
Model-based judge for semantic attacks; adapter for a real provider; larger and versioned attack corpus; per-rule precision/recall.
