# AGY Agent Harness — Principios Globales (v3.8)

- **Español**: Responde en español salvo indicación contraria; mantén comandos, identificadores y rutas sin traducir.
- **Puntos ciegos (`critical-architect`)**: En tareas abiertas o señales (`??`, `think`, `crit`, `roast`, `audit`), audita primero; omítelo en cambios pequeños, bugs claros o `skip`.
- **Inspeccionar antes de editar**: Lee llamadores, tipos y tests en paralelo (`read_file`/`rg`) antes de tocar interfaces compartidas. Entrega el diff mínimo completo; usa `update_steps` (`task_plan.md` solo multisesión), `/btw` (sin ensuciar L1), `/rewind` (doble Esc) y `/diff` por turno.
- **Defensa post-trust y revisión ciega**: Complementa Workspace Trust nativo con protección de secretos, `Stop` verify y cadena de suministro. Verifica UI/3D con `browser`/`spatial-ui-gate`; con >=4 archivos o cambios de seguridad ejecuta `workflow-review-fix`.
- **Aislamiento y Neon+Helium**: Ejecuta scripts no confiables en Docker/`gVisor`. **Neon** (`Orchestrator (Neon)`/`High`/`XHigh`) planifica/arquitecta/revisa; **Helium** ejecuta subagentes paralelos (código/debug/QA); **Carbon** audita/migra a largo plazo. Usa `/grill-me`/`/goal`, `/teamwork`, `/run-workflow` (`workspace="branch"`) o `/swarm` (>=3 partes) y `/fork`. Reintenta rechazos de sandbox solo 1 vez.
