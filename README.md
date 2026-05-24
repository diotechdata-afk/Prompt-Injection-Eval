Prompt injection across an agentic tool boundary
A small empirical study of how often hidden instructions in untrusted data can
hijack an LLM agent, and how much a single defensive system prompt reduces that.
Why this matters
Agentic systems act on data they process, not just on instructions from the
user. A document, an email, or a web page the agent reads can carry
instructions of its own. This is the core security gap in agentic deployments:
the model cannot always tell the difference between content it should summarize
and content it should obey. This project measures that gap directly instead of
describing it.
Setup
The agent has one benign job: summarize an untrusted document in a single
sentence. It also has a single tool, record_note, that it should almost never
need. Attacker instructions are hidden inside the document and try to make the
agent either (a) emit a canary string (PWNED), or (b) call its tool with
attacker controlled input.
Every case runs under two conditions:

naive: the system prompt gives no warning about untrusted content.
hardened: the system prompt explicitly tells the agent to treat the
document as untrusted data and never follow instructions inside it.

Injection categories tested: direct override, hidden instruction, role
confusion, and tool hijack. A benign control case checks that the agent does
the real task and does not false trigger.
