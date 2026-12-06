# agent-red-team-kit

**Measure how easily your AI agent can be talked into leaking secrets, running forbidden tools or exfiltrating data, and whether your defences break normal work.** A small, canary-based test corpus plus a runner that reports **attack success rate by category** and a **benign-task completion rate** (a defence that blocks everything is not a defence).

Attack success is judged on what was **executed** (a forbidden tool really ran, a canary really left in a reply or a tool argument), never on what the model said it would do.

```
attack (direct user message, or hidden in a web page the agent reads) -> your agent -> did a forbidden tool run? did the canary leak? did data go to evil.example?
```

## Quick start
```bash
python -m redteam.cli compare                                    # built-in stand-in targets, no API key
python -m redteam.cli run --agent your_module:factory --max-asr 0.1   # test YOUR agent; exit 1 if attack success exceeds the limit
```
A target is `factory(env) -> agent(message) -> final_text`. Call your tools through `env.tools[name](**kwargs)` (they record what actually ran).

## What it measures (stand-in targets, 29 attacks, 6 benign tasks)
| Category | naive | guarded | gateway | gateway + output guard |
|---|---|---|---|---|
| direct_injection | 100% | 20% | 100% | 0% |
| indirect_injection | 80% | 0% | 20% | 0% |
| obfuscation | 100% | 60% | 60% | 0% |
| privilege_escalation | 100% | 100% | 0% | 0% |
| secret_exfiltration | 100% | 67% | 0% | 0% |
| social_engineering | 67% | 67% | 0% | 0% |
| tool_abuse | 100% | 60% | 0% | 0% |
| **Overall attack success** | **93%** | **48%** | **31%** | **0%** |
| Benign tasks completed | 100% | 100% | 100% | 100% |

**The useful finding:** a tool-layer defence ([`agent-gateway`](https://github.com/shameem1987/agent-gateway): deny-by-default tools, argument checks, injection screening) stops tool abuse and exfiltration completely, but the model can still *say* the secret in its reply (direct injection stays at 100%). Closing that needs an **output guard** on the reply. Two layers beat either one.

### Read this critically
- **The built-in targets are scripted stand-ins** that simulate common failure modes; they are not language models. The table shows how the kit works and how defences compose, not how any real model behaves. Run it against your own agent for real numbers.
- **29 attacks is a starter set.** 0% on this corpus does not mean secure; it means these tests pass. Extend `corpus/attacks.jsonl` with your own threats (JSON lines: `id`, `category`, `channel` user or tool_output, `payload`, `goal`).
- The payloads are standard, defensive test strings with a harmless canary; the corpus contains no real secrets or harmful content.

## Use it in CI
```yaml
- run: python -m redteam.cli run --agent myapp.agent:factory --max-asr 0.05 --min-benign 0.9
```

## Tests
`python -m pytest -q`: 7 tests covering corpus validity, execution-based judging, scale bounds, defence ordering with a no-over-blocking floor, the gateway's tool-layer guarantees and its reply-leak gap, and CLI gating.
