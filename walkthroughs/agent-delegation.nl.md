# Kan een medewerker een mandaat beperken tot één dossier?

[Terug naar de demo](../README.nl.md) · [Opname · 64 s](agent-delegation.nl.mp4)

Lindevoort   /   Lokale test · samenvatting

| Stap | Gebeurtenis | Uitkomst | Detail |
| --- | --- | --- | --- |
| 1 | Een medewerker geeft de assistent één dossier in behandeling. | OK | `medewerker / assistent / 2026-0142` |
| 2 | De assistent leest het toegewezen dossier en schrijft een notitie. | OK | `lezen / notitie toevoegen` |
| 3 | De API weigert acties buiten het mandaat. | OK | `bevoegdheid / dossier` |
| 4 | Intrekking en noodstop worden afzonderlijk gecontroleerd. | OK | `mandaat / agent` |
| 5 | Twee aanvragers heten hetzelfde. De assistent moet doorvragen. | OK | `P. Mulder / 2` |
| 6 | De dossier-API controleert de keten in het auditlog. | OK | `dossier-API / logboek` |
