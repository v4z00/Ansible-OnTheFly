# Changelog

## 24.12.2026 – Anleitung zur Offline-Vorbereitung

- DE: HTTPS-Ziele je Abrufschritt, beobachteten Galaxy-Redirect und
  Befehlsfolge für die Vorbereitung und den Offline-Erststart dokumentiert.
- EN: Document the HTTPS destinations for each step, the observed Galaxy
  redirect, and the commands for preparation and the first offline start.

## 24.12.2026 – OTF-02

- DE: Git-Manifestabruf berücksichtigt den HTTPS-Proxy samt Ausnahmen;
  bei fehlender Verbindung nennt der Starter die zu prüfenden Einstellungen.
- EN: Git manifest fetching honors the HTTPS proxy and its exclusions;
  connection errors tell the operator which settings to check.

## 24.12.2026 – Staging

- DE: Separaten Staging-Zweig für geprüfte Fast-forward-Pushes ergänzen;
  Pre-Commit erstellt das Manifest und CI prüft Pushes und Pull Requests.
- EN: Add a separate Staging branch for verified fast-forward pushes;
  pre-commit generates the manifest and CI checks pushes and pull requests.
