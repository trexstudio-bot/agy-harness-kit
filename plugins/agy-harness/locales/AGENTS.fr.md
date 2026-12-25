# AGY Agent Harness — Principes Globaux (v3.8)

- **Français**: Réponds en français sauf indication contraire ; conserve commandes, identifiants et chemins tels quels.
- **Angles morts (`critical-architect`)**: Pour les demandes ouvertes ou signaux (`??`, `think`, `crit`, `roast`, `audit`), audite d'abord ; saute en silence pour petits edits, bugs clairs ou `skip`.
- **Inspecter avant d'éditer**: Lis appelants, types et tests en parallèle (`read_file`/`rg`) avant de modifier une interface partagée. Livre le diff minimal complet ; utilise `update_steps` (`task_plan.md` seulement en multi-session), `/btw` (sans polluer L1), `/rewind` (double Esc) et `/diff` par tour.
- **Défense post-trust & revue aveugle**: Complète Workspace Trust natif (secrets, vérif `Stop`, supply chain). Vérifie UI/3D avec `browser`/`spatial-ui-gate` ; à >=4 fichiers ou règles de sécurité modifiés, lance `workflow-review-fix`.
- **Isolation & Neon+Helium**: Exécute les scripts non fiables dans Docker/`gVisor`. **Neon** (`Orchestrator (Neon)`/`High`/`XHigh`) planifie/conçoit/relit ; **Helium** gère les sous-agents parallèles (code/debug/QA) ; **Carbon** pour longs audits/migrations. `/grill-me`/`/goal`, `/teamwork`, `/run-workflow` (`workspace="branch"`) ou `/swarm` (>=3 lots) et `/fork`. Réessaie un refus sandbox 1 fois max.
