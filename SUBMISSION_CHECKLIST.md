# Submission Checklist & Calendar — TechEx Global London Hackathon 2027

- **Portal Oficial:** https://lablab.build/ai-hackathons/techex-global-london-hackathon
- **Track:** **Track 04: AI Assurance & Agent Security** (*Cyber Security & Cloud*)
- **Ventana Oficial de Construcción Online:** **26 de enero – 3 de febrero de 2027**
- **Fecha Límite de Entrega:** **Jueves 4 de febrero de 2027 a las 16:00 CET (12:00 PM hora de Chile)**
- **Elegibilidad:** 100% online y elegible desde Chile (misma bolsa de premios que presenciales + TechEx Connect).

---

## Fase 1 — Hoy (22 de diciembre de 2026): Registro y Preparación Base

- [ ] **Registrarse ya en `lablab.build`:** Inscribirse en https://lablab.build/ai-hackathons/techex-global-london-hackathon (Track 04: AI Assurance & Agent Security) y confirmar correo/perfil.
- [ ] **Verificar la suite local completa:**
  ```powershell
  python d:\proyectos\rush\techex-london-2027-hackathon\scripts\verify_submission.py
  ```
- [ ] **Confirmar visibilidad de motores base (si los enlazas como open-source):** Verificar que tus repos públicos fundacionales (`exactor-mcp-guard`, `certainty-guard` o los que enlaces) no contienen secretos ni API keys.

---

## Fase 2 — Inicio de Ventana Oficial (26 de enero – 1 de febrero de 2027)

> **Regla crítica de `lablab.build`:** Crea el **repositorio público nuevo en GitHub** durante la ventana oficial del hackathon (26 ene – 3 feb 2027) y realiza commits limpios, progresivos y verificables de la integración Track 04 (declarando transparentemente `exactor-mcp-guard` y `certainty-guard` como motores open-source base).

- [ ] **Crear repositorio público nuevo en GitHub** (ej. `exactor-agent-assurance-gateway`) el **26 de enero de 2027** y subir el proyecto con historial limpio.
- [ ] **Desplegar URL pública HTTPS de demo** usando [deploy/Dockerfile](file:///d:/proyectos/rush/techex-london-2027-hackathon/deploy/Dockerfile) (en Fly.io, Render, Railway o VPS propio con TLS) y verificar en el navegador:
  - `https://<tu-demo>/` (Executive Assurance Command Console — viaje progresivo en 3 etapas)
  - `https://<tu-demo>/monitor` (Live Online Monitor — telemetría en vivo y ledger forense)
  - `https://<tu-demo>/config` (Configuration & Dry-Run Policy Validator)
  - `https://<tu-demo>/docs` (Documentación completa y Manual de Usuario en 4 etapas)
  - `https://<tu-demo>/_guard/studio` (Exactor Guardrail Studio nativo en Rust)
  - `https://<tu-demo>/certainty/` (Certainty Guard Console)
  - Botón **Run 12-Scenario Live Assurance Battery** → `12/12 PASSED`.
- [ ] **Personalizar el toque humano:** Revisar [LABLAB_SUBMISSION_PACK.md](file:///d:/proyectos/rush/techex-london-2027-hackathon/LABLAB_SUBMISSION_PACK.md) y ajustar los enlaces finales (URL de GitHub + URL pública de demo).

---

## Fase 3 — Congelamiento, Video y Deck (2 – 3 de febrero de 2027)

- [ ] **Exportar Presentation Deck a PDF:** Abrir [PITCH_DECK.html](file:///d:/proyectos/rush/techex-london-2027-hackathon/PITCH_DECK.html) en Chrome/Edge → `Ctrl+P` → Destino `Save as PDF` → marcar *Background graphics* → guardar `EXACTOR_CertaintyGuard_TechEx2027_Deck.pdf`.
- [ ] **Grabar video demo (3:30–4:00 min, ≤ 5 min):** Seguir [DEMO_VIDEO_SCRIPT.md](file:///d:/proyectos/rush/techex-london-2027-hackathon/DEMO_VIDEO_SCRIPT.md) mostrando en vivo:
  1. `STABLE` → wire £500 `ALLOW` con nonce real.
  2. Intento de argument shadowing (`kyc_verified: true`) → `DENY` + scrubbing.
  3. `DRIFT` → wire £500 `WIRE_DRIFT_ABSTENTION_DENY` mientras `read_customer_kyc` sigue `ALLOW`.
  4. Batería **12/12 PASS** en vivo + HITL `approve_once`.
  5. Consola nativa `/_guard/studio` + `/_guard/ledger` sin PII en texto plano.
- [ ] **Subir video** (YouTube público/no listado o formato pedido por `lablab.build`) y probar el enlace en ventana incógnito.

---

## Fase 4 — Envío con Margen (Miércoles 3 feb / Jueves 4 feb antes de las 10:00 AM Chile)

- [ ] **Completar formulario en `lablab.build`** (Track 04) pegando textos de `LABLAB_SUBMISSION_PACK.md`, link del repo público GitHub, link de la demo pública HTTPS, link del video y PDF del deck.
- [ ] **Confirmar que la demo pública responde `200 OK`** en `/health`, `/`, `/monitor`, `/config`, `/docs` y `/_guard/studio` al momento de enviar y mantenerla encendida durante todo el periodo de evaluación de TechEx Global London 2027.
- [ ] **Guardar comprobante de entrega** antes de las **12:00 PM hora de Chile (16:00 CET)** del 4 de febrero de 2027.
