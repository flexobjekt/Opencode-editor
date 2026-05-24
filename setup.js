#!/usr/bin/env node
const fs = require('fs');
const path = require('path');
const readline = require('readline');
const crypto = require('crypto');
const dotenv = require('dotenv');

const envPath = path.join(process.cwd(), '.env');
const existingConfig = fs.existsSync(envPath) ? dotenv.parse(fs.readFileSync(envPath)) : {};
const autoMode = process.argv.includes('--yes') || process.argv.includes('--default');
if (autoMode) {
  console.log('⚡ Automatisches Setup aktiviert: .env wird mit Standardwerten erstellt.');
}

const questions = [
  { name: 'PORT', message: 'Server-Port', default: existingConfig.PORT || '3100' },
  { name: 'STRIPE_SECRET_KEY', message: 'Stripe Secret Key', default: existingConfig.STRIPE_SECRET_KEY || '' },
  { name: 'FIVERR_API_TOKEN', message: 'Fiverr API Token', default: existingConfig.FIVERR_API_TOKEN || '' },
  { name: 'UPWORK_API_TOKEN', message: 'Upwork API Token', default: existingConfig.UPWORK_API_TOKEN || '' },
  { name: 'SHOPIFY_STORE', message: 'Shopify Store URL', default: existingConfig.SHOPIFY_STORE || 'https://your-shop-name.myshopify.com' },
  { name: 'SHOPIFY_TOKEN', message: 'Shopify Access Token', default: existingConfig.SHOPIFY_TOKEN || '' },
  { name: 'OPENAI_API_KEY', message: 'OpenAI API Key', default: existingConfig.OPENAI_API_KEY || '' },
  { name: 'LOCAL_STORAGE_KEY', message: 'Lokaler Speicher-Schlüssel (optional, sichert storage.json)', default: existingConfig.LOCAL_STORAGE_KEY || '' },
  { name: 'SETUP_ADMIN_TOKEN', message: 'Admin-Token für geschützte API-Konfiguration', default: existingConfig.SETUP_ADMIN_TOKEN || '' },
  { name: 'AUTO_PAYOUT_THRESHOLD', message: 'Auto-Payout Threshold (EUR)', default: existingConfig.AUTO_PAYOUT_THRESHOLD || '100' },
  { name: 'CRON_INTERVAL', message: 'Cron interval for Fiverr agent', default: existingConfig.CRON_INTERVAL || '*/15 * * * *' }
];

const rl = readline.createInterface({ input: process.stdin, output: process.stdout });

function askQuestion(text) {
  return new Promise(resolve => rl.question(text, answer => resolve(answer.trim())));
}

async function main() {
  const platformInfo = process.platform === 'linux' ? 'Linux / Ubuntu / Mint' : process.platform;
  console.log(`\n=== Autonome Agenten Setup (${platformInfo}) ===\n`);

  const config = { ...existingConfig };

  for (const question of questions) {
    if (autoMode) {
      if (question.name === 'SETUP_ADMIN_TOKEN') {
        config[question.name] = existingConfig.SETUP_ADMIN_TOKEN || crypto.randomBytes(16).toString('hex');
        continue;
      }
      if (question.name === 'LOCAL_STORAGE_KEY') {
        config[question.name] = existingConfig.LOCAL_STORAGE_KEY || crypto.randomBytes(24).toString('hex');
        continue;
      }
      config[question.name] = existingConfig[question.name] || question.default;
      continue;
    }

    const suffix = question.default ? ` [${question.default}]` : '';
    const answer = await askQuestion(`${question.message}${suffix}: `);

    if (question.name === 'SETUP_ADMIN_TOKEN') {
      if (answer) {
        config[question.name] = answer;
      } else if (existingConfig.SETUP_ADMIN_TOKEN) {
        config[question.name] = existingConfig.SETUP_ADMIN_TOKEN;
      } else {
        const generated = crypto.randomBytes(16).toString('hex');
        config[question.name] = generated;
        console.log('  ✔️ Kein Admin-Token eingegeben, ein sicherer Token wurde automatisch erzeugt.');
      }
      continue;
    }

    if (question.name === 'LOCAL_STORAGE_KEY') {
      if (answer) {
        config[question.name] = answer;
      } else if (existingConfig.LOCAL_STORAGE_KEY) {
        config[question.name] = existingConfig.LOCAL_STORAGE_KEY;
      } else {
        const generated = crypto.randomBytes(24).toString('hex');
        config[question.name] = generated;
        console.log('  ✔️ Kein lokaler Speicher-Schlüssel eingegeben, ein sicherer Schlüssel wurde automatisch erzeugt.');
      }
      continue;
    }

    config[question.name] = answer || question.default;
  }

  const envData = Object.entries(config)
    .map(([key, value]) => `${key}=${value.replace(/\n/g, '')}`)
    .join('\n');

  fs.writeFileSync(envPath, envData + '\n', { encoding: 'utf8' });
  rl.close();

  console.log('\n✅ .env-Datei wurde erstellt/aktualisiert.');
  console.log('Bitte prüfe die Datei und starte das Projekt mit `npm start`.');
  console.log('Wenn du möchten, dass Tokens automatisch validiert werden, setze gültige Werte ein.\n');
}

main().catch(err => {
  console.error('Fehler im Setup:', err);
  rl.close();
  process.exit(1);
});
