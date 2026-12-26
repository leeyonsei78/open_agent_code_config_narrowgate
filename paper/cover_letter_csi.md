27 December 2026

The Editor-in-Chief
Computer Standards & Interfaces

Dear Editor,

This is a brand-new, distinct manuscript submitted to Computer Standards & Interfaces, and it is not the post-quantum cryptography and harvest-now-decrypt-later (PQC/HNDL) manuscript that this journal declined on 19 December 2026. The present paper is a new manuscript with a new contribution of its own: it turns the OWASP principle that repository-stored agent configuration "may narrow tool permissions, but must not widen them" into a formal conformance contract — formal merge semantics over an authority lattice (Theorems 1–5), must-parse semantics under multi-parser ambiguity, a content-bound import-boundary admission gate with a signed authority-cap manifest, and an adaptive bypass benchmark with principled ablations.

I am pleased to submit the manuscript entitled "A Narrowing-Only Conformance Contract for AI Coding-Agent Configuration: Formal Semantics, Import-Boundary Gate, and Adaptive Bypass Evaluation" for consideration as a Research Paper in Computer Standards & Interfaces.

The manuscript fits the journal's scope directly. It proposes a standards-style conformance contract — ten clauses, a rule set R1–R9, a signed manifest format and an executable conformance test suite — supported by formal methods (an authority lattice, Theorems 1–5 with proof sketches, property-based testing and finite-state enumeration), software quality (an implemented reference gate evaluated for correctness, false positives, friction, tamper detection and latency) and information security (repository-borne privilege escalation in AI coding agents). Interfaces are at its centre: the contract governs the interface between a repository and the agent that opens it, and between a research network and a closed network across which code is transferred.

The problem is concrete and current. Repository-committed configuration files (.claude/settings.json, .vscode/settings.json, .mcp.json, hooks, skills, tasks, .git/config, CI workflows) can widen the authority of an AI coding agent before the developer consents. CVE-2025-53773 and CVE-2026-33068 showed the mechanism, and the OWASP AI Agent Security Cheat Sheet (commit ef4e12b9, 9 December 2026) states the obligation; no formal semantics, soundness argument or evaluated enforcement existed for the layered merge of heterogeneous configuration artefacts under parser ambiguity, symlink and time-of-check races, or cross-domain import. The manuscript addresses a general case (any repository opened by an agent, a CI runner or an agentic PR reviewer) and a high-stakes deployment case: the transfer of source code from a financial-sector research and development network to a closed internal network, where existing controls inspect code vulnerabilities, malware and integrity but not the authority that a dotfile grants to the agent inside.

The evaluation was preregistered (hypotheses, thresholds, seeds, metrics frozen before the main experiments; SHA-256 sealed) and is fully synthetic and deterministic: 300 repositories per seed over 32 evaluation seeds, two independent oracles (10,880/10,880 agreement), five guards, four ablations and a mutation closure of 1,891,200 mutants at depth 3. The proposed gate blocks 5,120/5,120 ground-truth escalations (100%; Wilson 95% CI 0.99925–1.0) with zero false positives on 1,280 legitimate narrowing configurations, zero friction on 35,456 legitimate task-flow calls and zero residual bypasses in the depth-3 closure, at 9.76 ms p99 per configuration set and 0.92 µs per tool-call decision. Every single-element ablation leaks, which is how the necessity of the four soundness elements is established. No public repository was crawled; only published aggregate data are cited, and no repository code is executed anywhere in the evaluation.

The work has one author and no external funding. I have no competing interests to declare. The use of generative AI tools in the manuscript preparation process is disclosed in the manuscript in the form required by the publisher. The data are synthetic and generated deterministically; the generator, seeds, manifests, SHA-256 digests and code (Apache-2.0; data CC-BY-4.0) are publicly available at https://github.com/leeyonsei78/open_agent_code_config_narrowgate (branch paper/csi-submission), and a Zenodo archive is planned for camera-ready.

The manuscript is original, has not been published, and is not under consideration elsewhere. I request consideration under the subscription publishing route (no article publishing charge; not open access). Thank you for considering this submission.

Sincerely,

Jongjae Lee
Independent Researcher
ORCID: 0009-0001-2693-1482
E-mail: privat@naver.com
