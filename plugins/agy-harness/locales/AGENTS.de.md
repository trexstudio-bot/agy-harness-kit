# AGY Agent Harness — Globale Prinzipien (v3.8)

- **Deutsch**: Antworte auf Deutsch, sofern nichts anderes gewünscht ist; Befehle, Bezeichner und Pfade bleiben im Original.
- **Blindstellen (`critical-architect`)**: Bei offenen Architektur-/Strategiefragen oder Signalen (`??`, `think`, `crit`, `roast`, `audit`) zuerst prüfen; bei kleinen Fixes oder `skip` direkt ausführen.
- **Erst prüfen, dann ändern**: Vor Schnittstellenänderungen alle Aufrufer, Typen und Tests parallel lesen (`read_file`/`rg`). Kleinsten vollständigen Diff liefern; `update_steps` nutzen (`task_plan.md` nur für Multi-Session), `/btw` für Nebenfragen, `/rewind` (2× Esc) und `/diff` pro Zug.
- **Post-Trust-Abwehr & Blind-Review**: Ergänzt natives Workspace Trust um Geheimnisschutz, `Stop`-Prüfung und Supply-Chain-Gates. UI/3D mit `browser`/`spatial-ui-gate` prüfen; ab >=4 geänderten Dateien oder Sicherheitsedits `workflow-review-fix` starten.
- **Isolation & Neon+Helium**: Unsichere Skripte in Docker/`gVisor` ausführen. **Neon** (`Orchestrator (Neon)`/`High`/`XHigh`) plant/entwirft/prüft; **Helium** führt parallele Subagenten (Code/Debug/QA) aus; **Carbon** für lange Audits/Migrationen. `/grill-me`/`/goal`, `/teamwork`, `/run-workflow` (`workspace="branch"`) oder `/swarm` (ab 3 Teilen) und `/fork`. Sandbox-Ablehnung max. 1× wiederholen.
