# Separated Release Pipelines (Per AH-SOL-MAP-0.4.1-R1)

Two strictly isolated release pipelines will be maintained here in Work Package 4.5:

1. `release-localcore.yml` — Builds and signs `LocalCore` services + `AccountantHub.Desktop` (WiX installer). Never reads `src/CloudEdge/` or `poc/`.
2. `release-cloudedge.yml` — Builds Linux container for `AccountantHub.Portal.Api` and static SPA bundle for `AccountantHub.Portal.Web` using only `src/Shared/AccountantHub.Contracts/` and `src/CloudEdge/`. Never reads `src/LocalCore/` or `poc/`.
