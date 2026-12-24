# Changelog

## 0.1.2 – 24.12.2026

- DE: Signierte Upstream-Releases für Allgm und optional CoreDC prüfen,
  Offline-Caches erneut verifizieren und Rückrollschutz anwenden. Private
  Laufdaten unter Linux und WSL bevorzugt im RAM ablegen.
- DE: HTTPS-Proxy beim Git-Manifestabruf berücksichtigen. Proxy-Ziele und
  Offline-Vorbereitung sind dokumentiert. Bestehende Caches aus dem früheren
  `main`-Verfahren für den gewünschten Kanal neu vorbereiten.
- EN: Verify signed upstream releases for Allgm and optional CoreDC,
  reverify offline caches, and enforce rollback protection. Prefer RAM for
  private run data on Linux and WSL.
- EN: Honor the HTTPS proxy when fetching manifests with Git. The docs cover
  proxy destinations and offline preparation. Prepare caches from the former
  `main` workflow again for the intended channel.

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
