# CTI Platform - Quick Start Guide

## 🚀 Avvio Rapido

### 1. Installa Dipendenze

```bash
# Backend
cd backend
npm install

# Frontend (in un altro terminale)
cd frontend
npm install
```

### 2. Avvia Backend

```bash
cd backend
npm run dev
```

✅ Backend attivo su: http://localhost:3001

### 3. Avvia Frontend

```bash
cd frontend
npm run dev
```

✅ Frontend attivo su: http://localhost:3000

## 🔑 API Keys (già configurate)

Le API keys sono già nel file `backend/.env`:

- ✅ **VirusTotal**: Configurata
- ✅ **AbuseIPDB**: Configurata
- ✅ **CVEFeed**: Configurata

## 📋 Funzionalità Principali

### 1. Scanner IOC (Detection Tab)
- Scansiona IP: `8.8.8.8`
- Scansiona Domain: `google.com`
- Scansiona Hash: MD5/SHA1/SHA256
- Export: YARA, Sigma, Trellix

### 2. CVE Tracker (CVE Tab)
- Windows CVE recenti
- CVSS scoring
- **ATTENZIONE**: Max 30 richieste/ora

### 3. Mappa Geografica (Geographic Tab)
- Globo 3D interattivo
- Italia divisa in 6 regioni
- Risk level per regione

### 4. AI Assistant
- Click sul bottone chat in basso a destra
- Chiedi analisi threat intelligence
- Context-aware (legge scansioni recenti)

### 5. Analytics (Overview + Trends)
- Statistiche real-time
- Grafici interattivi
- Trend storici

## 🐳 Alternativa Docker

```bash
docker-compose up -d
```

## ⚠️ Rate Limits

- **CVEFeed**: 30 richieste/ora (controllato automaticamente)
- **API Generale**: 100 richieste/15min per IP

## 🔧 Opzionali

Per attivare funzioni avanzate, aggiungi in `backend/.env`:

```env
# OpenAI per AI Assistant
OPENAI_API_KEY=sk-your-key

# OpenCTI per Threat Actors
OPENCTI_URL=http://localhost:8080
OPENCTI_TOKEN=your-token
```

## 📊 Database

SQLite automatico in `backend/database/cti_platform.db`
- Cache CVE (1 ora)
- Storico scansioni
- Chat history

## ✨ Test Rapido

1. Vai su http://localhost:3000
2. Click su "Detection" tab
3. Seleziona "IP Address"
4. Scansiona: `1.1.1.1`
5. Vedi risultati VirusTotal + AbuseIPDB
6. Click "YARA" per export regola

## 🎨 Theme

Cyber theme con:
- Colori: cyan (#00d9ff) + purple (#7c3aed)
- Effetti glow
- Animazioni fluide
- Dark mode

## 📱 Browser Support

- Chrome/Edge (consigliato)
- Firefox
- Safari

## 🛠️ Troubleshooting

**Porta già in uso?**
```bash
# Cambia porta in backend/.env
PORT=3002

# Aggiorna frontend/.env.local
NEXT_PUBLIC_API_URL=http://localhost:3002
```

**Errore dependencies?**
```bash
rm -rf node_modules package-lock.json
npm install
```

**CVE rate limit?**
- Attendi 1 ora
- I CVE cached sono disponibili

---

**🎯 Ready to go! Buona caccia alle minacce!**
