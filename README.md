# Opencode-editor

Autonome Agenten mit echten API-Integrationen.

## Installation

```bash
npm install
```

## Terminal Setup auf Linux / Ubuntu / Mint

```bash
npm run setup
```

Das Setup-Skript läuft direkt im Terminal und erzeugt eine `.env`-Datei. Wenn kein Admin-Token oder kein lokaler Speicher-Schlüssel angegeben wird, erstellt das Skript automatisch sichere Werte.

## Konfiguration

Erstelle eine `.env` Datei im Projektordner mit den benötigten Umgebungsvariablen:

```env
PORT=3100
STRIPE_SECRET_KEY=sk_test_...
FIVERR_API_TOKEN=...
UPWORK_API_TOKEN=...
SHOPIFY_STORE=https://your-shop-name.myshopify.com
SHOPIFY_TOKEN=...
OPENAI_API_KEY=...
LOCAL_STORAGE_KEY=your-local-storage-passphrase
SETUP_ADMIN_TOKEN=mein-geheimer-token
PAYPAL_CLIENT_ID=...
PAYPAL_SECRET=...
TRADE_REPUBLIC_API_KEY=...
SUMUP_ACCESS_TOKEN=...
MOLLIE_API_KEY=...
AUTO_PAYOUT_THRESHOLD=100
CRON_INTERVAL=*/15 * * * *
```

## Starten

```bash
npm start
```

## Einrichten

```bash
npm run setup
```

Dies startet ein interaktives Setup, das eine `.env`-Datei mit den benötigten API-Tokens und Konfigurationen erzeugt.

### Runtime-Konfiguration per API

Wenn du die App zur Laufzeit konfigurieren möchtest, setze zusätzlich eine Admin-Token-Variable oder erzeuge sie per Face ID im Dashboard:

```env
SETUP_ADMIN_TOKEN=mein-geheimer-token
```

Alternativ kannst du den Admin-Token direkt im Browser unter `/dashboard` mit Face ID / WebAuthn generieren. Danach kannst du mit einem gesicherten POST-Request Token-Werte speichern:

```bash
curl -X POST http://localhost:3100/configure \
  -H "Content-Type: application/json" \
  -H "x-admin-token: mein-geheimer-token" \
  -d '{"OPENAI_API_KEY":"sk-...","STRIPE_SECRET_KEY":"sk-..."}'
```

Die API schreibt die Werte in `.env` und aktualisiert die laufende Umgebung.

### Einmaliges Passwort und mobile Genehmigung

Für Auszahlungen kann die App ein einmaliges Passwort (OTP) verwenden und eine mobile Freigabe anfordern. Das funktioniert über das Dashboard oder per API.

```bash
curl -X POST http://localhost:3100/otp/request \
  -H "Content-Type: application/json" \
  -H "x-admin-token: mein-geheimer-token"
```

```bash
curl -X POST http://localhost:3100/mobile-approval/request \
  -H "Content-Type: application/json" \
  -H "x-admin-token: mein-geheimer-token"
```

Der mobile Freigabe-Link kann auf deinem Smartphone geöffnet werden, um die Auszahlung mit biometrischer Bestätigung zu erlauben.

### Konto-Verknüpfung und sichere Speicherung

Du kannst Auszahlungskonten einmalig verknüpfen und sicher lokal speichern. Die Account-Daten werden in `storage.json` gehalten und mit `LOCAL_STORAGE_KEY` verschlüsselt.

Beim Speichern werden die Daten automatisch validiert und die Anbieter-API kontrolliert.

```bash
curl -X POST http://localhost:3100/accounts \
  -H "Content-Type: application/json" \
  -H "x-admin-token: mein-geheimer-token" \
  -d '{"method":"paypal","credentials":{"clientId":"...","secret":"..."}}'
```

Verfügbare Methoden:

- `paypal`
- `trade_republic`
- `sumup`
- `mollie`

Mit diesem Endpoint gibst du deine Anmelde- oder API-Daten ein, die anschließend auf deinem Gerät gesichert werden.

### Manuelle Auszahlungen

Der Service bietet eine gesicherte Auszahlungsschnittstelle für dich als Betreiber:

```bash
curl -X POST http://localhost:3100/payout \
  -H "Content-Type: application/json" \
  -H "x-admin-token: mein-geheimer-token" \
  -d '{"method":"paypal","amount":150.00,"destination":"deine-paypal-email@example.com"}'
```

Verfügbare Auszahlungsmethoden:

- `paypal`
- `trade_republic`
- `sumup`
- `mollie`

### Aufgabenwarteschlange und 24/7-Betrieb

Das System verarbeitet Aufgaben kontinuierlich in einer Queue. Neue Jobs können über das Terminal über einen API-Request hinzugefügt werden, ohne bestehende Jobs zu vernachlässigen.

```bash
curl -X POST http://localhost:3100/tasks \
  -H "Content-Type: application/json" \
  -H "x-admin-token: mein-geheimer-token" \
  -d '{"department":"fiverr","description":"Neue Fiverr-Jobausführung","data":{"orderId":"12345"},"needsApproval":true}'
```

Der Status der Queue kann über das Dashboard oder direkt per API abgerufen werden:

```bash
curl -X GET http://localhost:3100/status \
  -H "x-admin-token: mein-geheimer-token"
```

Neue Abteilungen lassen sich bei Bedarf hinzufügen:

```bash
curl -X POST http://localhost:3100/departments \
  -H "Content-Type: application/json" \
  -H "x-admin-token: mein-geheimer-token" \
  -d '{"name":"innovation","workers":2}'
```

Wenn ein Task eine Lösungsvorlage abgeben muss, kann diese im Dashboard freigegeben werden:

```bash
curl -X POST http://localhost:3100/tasks/<TASK_ID>/approve \
  -H "Content-Type: application/json" \
  -H "x-admin-token: mein-geheimer-token"
```

### Lokale Sicherung

Kontostände, Aktivitätsprotokolle und verknüpfte Auszahlungskontodaten werden lokal in `storage.json` gespeichert. Wenn du `LOCAL_STORAGE_KEY` setzt, wird der Inhalt verschlüsselt.

### Dashboard

Das Dashboard unter `/dashboard` zeigt Kapital, Agentenstatus und Aktivitäten an. Dort kannst du:

- Auszahlungskonten verknüpfen
- Auszahlungen manuell auslösen- ein einmaliges Passwort (OTP) für Auszahlungen erzeugen
- mobile Genehmigungen per Smartphone freigeben- eingehende Kapitalströme überwachen

Die Dashboard-Aktionen verwenden denselben `SETUP_ADMIN_TOKEN`, den du in `.env` einstellst. Alternativ kann das Dashboard den Token per Face ID / WebAuthn für dich erzeugen und in `.env` speichern.

## Hinweise

- Fehlende API-Zugangsdaten werden erkannt und der jeweilige Agent überspringt die Ausführung.
- Der Stripe-Agent synchronisiert echtes Guthaben, sofern `STRIPE_SECRET_KEY` gesetzt ist.
- OpenAI wird für die automatische Inhaltserstellung verwendet, sofern `OPENAI_API_KEY` gesetzt ist.
