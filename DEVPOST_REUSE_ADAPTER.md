# Devpost & Cloud Hackathon Reuse Adapter (Q1–Q2 2027)

El paquete construido en `techex-london-2027-hackathon/` fue diseñado sin ataduras a ecosistemas cerrados (sin requerir Jira/Forge) para que puedas **reutilizar el mismo núcleo técnico, el contenedor Docker y el video base** en hackatones adicionales de **MCP, AI Agents y Seguridad en Devpost y plataformas cloud** durante Q1–Q2 2027.

---

## Cómo adaptar en < 60 minutos a cada tipo de convocatoria

| Tipo de Hackathon (Devpost / Cloud) | Qué reutilizar intacto | Qué personalizar (delta mínimo) |
|---|---|---|
| **MCP / Agent Security Hackathons (Devpost, Lablab, Anthropic/OpenAI ecosystem)** | `exactor-mcp-guard`, `certainty-guard`, `bridge/signer.py`, `redteam/assurance_runner.py`, `/_guard/studio`, `deploy/Dockerfile`. | Crear un nuevo archivo `policies/<vertical>-v1.yaml` y agregar 2 herramientas específicas del tema del hackathon en `mcp_server/regulated_mcp_server.py`. |
| **Cloud / Kubernetes / Envoy / FinOps Security Challenges (AWS, GCP, Azure, CNCF)** | Todo el gateway Docker + `exactor-mcp-guard` (sidecar HTTP/stdio) + `exactor-waf-guardian` (`ext_authz` Envoy). | Desplegar el mismo `deploy/Dockerfile` en **Cloud Run / Fly.io / ECS / AKS** y mencionar el modo sidecar nativo + despliegue soberano sin fuga de tráfico. |
| **RegTech / FinTech / Healthcare Compliance Hackathons** | Política `regulated-treasury-assurance-v1.yaml` (wire transfer > £10K HITL, GDPR/HIPAA PII clearance, SOC2 release gate) + mapeo EU AI Act / DORA en `ARCHITECTURE.md`. | Ajustar el copy del pitch (`LABLAB_SUBMISSION_PACK.md` y `PITCH_DECK.html`) al marco regulatorio local del sponsor (FCA UK, MAS, HIPAA US, CMF Chile). |
| **Agent Red-Teaming / Safety Benchmarks** | `redteam/assurance_runner.py` (12 escenarios) + `certainty-guard` (`GET /v1/gate` 288 estados). | Añadir escenarios `RT-13+` específicos del track (p. ej. escalación multi-agente, abuso de `tools/list`, o límites de volumen/cuota). |

---

## Regla de Higiene entre Hackatones (Anti-Descalificación)

1. **Transparencia total en el README:** Declarar siempre qué módulos son motores open-source fundacionales (`exactor-mcp-guard`, `certainty-guard`) y qué componentes/políticas/integraciones se construyeron **nuevos durante la ventana oficial** del hackathon específico.
2. **Nunca enviar el mismo proyecto sin cambios a dos hackatones con reglas de originalidad:** Agrega siempre al menos un diferenciador real y verificable con pruebas nuevas durante las fechas del evento (nueva integración MCP, nuevos escenarios de red-team, nuevo adaptador de identidad OIDC/JWT o nuevo dominio regulado).
3. **Mantén viva tu URL pública de demo durante todo el periodo de evaluación:** Verifica el calendario de *judging* de cada hackathon antes de apagar el contenedor cloud.
