28 December 2026

The Editors-in-Chief
Empirical Software Engineering

Dear Editors,

I am pleased to submit the manuscript entitled "A Narrowing-Only Conformance Contract for AI Coding-Agent Configuration: Formal Semantics, Import-Boundary Gate, and Adaptive Bypass Evaluation" for consideration as a Research Paper in Empirical Software Engineering.

The manuscript fits the journal's empirical software engineering scope directly. Its core is a preregistered, deterministic evaluation: a synthetic benchmark of 300 repositories per seed over 32 evaluation seeds with two independent oracles (10,880/10,880 agreement), five guards, four ablations and a mutation closure of 1,891,200 mutants at depth 3. The proposed gate blocks 5,120/5,120 ground-truth escalations (100%; Wilson 95% CI 0.99925–1.0) with zero false positives on 1,280 legitimate narrowing configurations, zero friction on 35,456 legitimate task-flow calls and zero residual bypasses in the depth-3 closure, at 9.76 ms p99 per configuration set and 0.92 µs per tool-call decision. Every single-element ablation leaks, which is how the necessity of the four soundness elements is established.

The paper adds two pieces of empirical evidence on real data. First, an offline wild audit of an independently published snapshot of 4,738 real repository configuration bundles (Galster et al. v1.0.0, Zenodo 10.5281/zenodo.19375880, CC-BY-4.0; no crawling, no network access, no repository code executed) confirms the blocking direction: all 514 bundles that declare authority beyond the operator baseline are blocked. Second, that audit's error analysis motivates a parameter-only refinement (R1b), re-run on the identical corpus with identical rules and parsers: adjudicated blocking precision on the blocked population rises from 84.25% to 92.75%, false positives fall from 97 to 48, artefact-registry coverage rises from 55.2% to 85.06%, the 93 admitted bundles carrying an unrecognised permission declaration drop to zero, and all 219 bundles flagged by the released harness-eval static scanner remain blocked. The refinement's limitations — including the false positives kept by design (plugin supply-chain keys) and its post-hoc, in-sample nature — are reported explicitly in Sections 5.12 and 7.

The problem the contract addresses is concrete and current. Repository-committed configuration files (`.claude/settings.json`, `.vscode/settings.json`, `.mcp.json`, hooks, skills, tasks, `.git/config`, CI workflows) can widen the authority of an AI coding agent before the developer consents. CVE-2025-53773 and CVE-2026-33068 showed the mechanism, and the OWASP AI Agent Security Cheat Sheet states the obligation; no formal semantics, soundness argument or evaluated enforcement existed for the layered merge of heterogeneous configuration artefacts under parser ambiguity, symlink and time-of-check races, or cross-domain import. The manuscript addresses a general case (any repository opened by an agent, a CI runner or an agentic PR reviewer) and a high-stakes deployment case: the transfer of source code from a financial-sector research and development network to a closed internal network.

The work has one author, was not funded, and has no competing interests to declare. The use of generative AI tools in the manuscript preparation process is disclosed in the manuscript in the form required by the publisher. The benchmark data are synthetic and generated deterministically; the reference implementation, generator, oracles, preregistration, sealed results and the R1/R1b wild-audit artefacts (with SHA-256 seals and dated parameter snapshots) are publicly available at https://github.com/leeyonsei78/open_agent_code_config_narrowgate (branch paper/emse-submission); the source dataset of the wild audit is not redistributed and is obtained from Zenodo under CC-BY-4.0. A Zenodo archive of the repository is planned for camera-ready.

The manuscript is original, has not been published, and is not under consideration elsewhere. Thank you for considering this submission.

Sincerely,

Jongjae Lee
Independent Researcher
ORCID: 0009-0001-2693-1482
E-mail: privat@naver.com
