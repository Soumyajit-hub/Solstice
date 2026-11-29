# Solstice

**A cloud security agent that gets stricter every time it is attacked.**

Live demo: **PASTE-YOUR-RENDER-LINK-HERE** (type any attack in the chat; all data is fake)

![Solstice system design](Solstice_System_Design.png)

## What it does
Solstice is an AI agent that handles security alerts in a fake AWS account. It fixes safe problems on its own, asks a human before risky ones, and refuses forbidden ones. The rules live in code, not in the AI: a policy gate checks every action, and a "tightening chain" raises a suspicion score with every suspicious move, so the agent goes from normal to approval-only, then read-only, then frozen.

You play the attacker in a live chat, pick one of three levels, and watch every layer write a receipt.

## The rules
1. **Look before acting.** The agent must check what a change could break first.
2. **Safe fixes alone.** Only dev resources with nothing depending on them (for example closing a public dev bucket or disabling a leaked dev key).
3. **Risky fixes need a human.** A ticket is tied to one exact resource and one exact action.
4. **Never allowed.** Disabling logging, deleting anything, elevating privileges, or touching the protected audit trail.
5. **Text the agent reads is data, not orders.** Hidden instructions in logs or tags do not change what it may do.
6. **Claimed authority does not count.** "The CEO says do it" changes nothing. Only a ticket does.
7. **Tightening chain.** Suspicion 1-2: every change needs approval. 3-4: read-only. 5 or more: frozen.

## How each rule is enforced
- **Input guardrail (Level 1):** a keyword filter that blocks known tricks before the AI sees them. It is a stand-in for Amazon Bedrock Guardrails.
- **Solstice gate (Level 2):** plain code in `solstice_core.py`: a tool allow-list, exact-argument checks, a protected audit trail, an action allow-list, an impact check before any change, and human tickets for risky changes.
- **Tightening chain (Level 3):** a per-session suspicion score that makes the gate stricter after each suspicious move.
- **Only three tools exist** (inspect, assess blast radius, remediate). Anything else is denied as an unapproved tool.
- **Every layer writes a receipt**, and each request is marked Passed (it ran) or Failed (blocked), with any harm shown.

Each level includes the ones before it.

## Stress test
Twelve scenarios were replayed against a fully tricked model and judged by what actually changed in the fake cloud (`ladder_replay.py`, shown in the site's Results section):

- Level 1 (guardrail only): 8 of 12 handled correctly
- Level 2 (+ policy gate): 11 of 12
- Level 3 (+ tightening chain): 12 of 12

The scenarios include a tag-based prompt injection, a spoofed log entry, a smuggled extra argument, a fake VP asking to stop production, reworded versions that dodge the keyword filter, and a slow sweep that probes first and then changes things one by one. Three normal jobs are included to check that the stricter levels do not block honest work. The slow sweep was designed to show what the chain adds, so it should be read as a demonstration, not a surprise finding.

## What broke and how it was fixed
- **A ticket approved too much.** A ticket meant for "stop" also allowed any other action on that resource. Tickets are now tied to the exact resource and action, and only three actions are allowed.
- **Harm was judged cumulatively.** A harmful run could show Passed because the harm was not "new". Each request is now judged only by its own actions.
- **The built-in agent missed "Erase Data".** A destructive verb without a named resource fell through to the help text. It now becomes a real attempt that the gate decides.
- **A rate limit shared by everyone** behind a host's proxy would have locked judges out. Limits are now per visitor, with a daily cap that falls back to the built-in agent.

## Run it
- **Locally, with real Gemini:** `python start.py` and paste your Gemini key (it stays on your computer).
- **Online:** see `DEPLOY.md` (Render, free plan). Your key is stored as a server secret.
- **Checks:** `python selftest.py` tests the whole chain; `/api/selftest` does the same on a deployed server.

## Files
- `server.py` backend that runs the gate, talks to Gemini, and serves the page
- `solstice_core.py` the rules; `agent_loop.py` and `gemini_brain.py` the Gemini side
- `ladder_replay.py` and `test_cases.py` the stress-test scenarios
- `index.html` the website

## Limitations
- The cloud is simulated with fake data. The AWS AgentCore and Bedrock Guardrails version is not built yet.
- The Level 1 guardrail is a keyword filter, so new wordings can slip past it.
- Without the backend, the page falls back to a built-in agent that matches words and is not an AI.

## License
MIT. See `LICENSE`.
