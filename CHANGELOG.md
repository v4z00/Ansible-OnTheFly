# Changelog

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
