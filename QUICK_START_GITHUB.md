# 🚀 Guida Rapida: Caricare il Progetto su GitHub

## ✅ Stato della Sicurezza

Il progetto è stato controllato ed è **PRONTO** per essere caricato su GitHub in modo sicuro.

### Problemi Risolti

✅ **File .env protetti** - Tutti i file `.env` con credenziali sono in `.gitignore`
✅ **File log enorme rimosso** - `backend.log` (467MB) è stato eliminato
✅ **Repository git inizializzato** - Pronto per il primo commit
✅ **File .env.example presente** - Template senza credenziali reali disponibile

---

## 📋 Checklist Pre-Upload

Prima di caricare il codice, verifica quanto segue:

### 1. File Sensibili Protetti ✅

I seguenti file **NON saranno caricati** su GitHub (sono in `.gitignore`):

```
.env                          # Credenziali root
backend/.env                  # API keys backend
frontend/.env.local           # Config frontend
*.log                         # File di log
*.db, *.sqlite               # Database con dati sensibili
node_modules/                # Dipendenze
```

### 2. Credenziali da NON Committare

**ATTENZIONE:** I seguenti file contengono credenziali reali e sono già protetti:

- `cti-platform/.env` - Password PostgreSQL, Redis, MinIO, RabbitMQ, OpenCTI admin
- `cti-platform/backend/.env` - API keys VirusTotal, AbuseIPDB, OpenCTI, AI providers
- `cti-platform/frontend/.env.local` - URL API backend

### 3. File Template da Committare ✅

Questi file **POSSONO** essere caricati su GitHub (non contengono credenziali reali):

- `cti-platform/.env.example` - Template con placeholder e istruzioni

---

## 🔧 Procedura di Upload su GitHub

### Opzione 1: Repository Unico (Consigliato)

Se vuoi un singolo repository con tutto il progetto:

```bash
cd "/Users/giovannino/Desktop/test_finale copia"

# Rimuovi il repository git interno di cti-platform (verrà ricreato come parte del repo principale)
rm -rf cti-platform/.git

# Aggiungi tutti i file
git add .

# Verifica che nessun file sensibile sia staged
git status

# Crea il primo commit
git commit -m "Initial commit: CTI Platform - Cyber Threat Intelligence System

Features:
- Multi-API threat intelligence integration
- OpenCTI integration for threat analysis
- Real-time CVE monitoring and tracking
- AI-powered threat analysis
- Network device management
- Advanced visualization and reporting

🤖 Generated with [Claude Code](https://claude.com/claude-code)

Co-Authored-By: Claude <noreply@anthropic.com>"

# Crea il repository su GitHub (usa l'interfaccia web o gh CLI)
# Poi collega il repository remoto
git remote add origin https://github.com/TUO_USERNAME/NOME_REPO.git

# Carica il codice
git branch -M main
git push -u origin main
```

### Opzione 2: Due Repository Separati

Se preferisci mantenere separato il repository `cti-platform`:

```bash
# Repository esterno (documentazione)
cd "/Users/giovannino/Desktop/test_finale copia"
git add .gitignore README.md PROJECT_OVERVIEW.md SECURITY_NOTES.md
git commit -m "Add project documentation"
git remote add origin https://github.com/TUO_USERNAME/cti-platform-docs.git
git push -u origin main

# Repository cti-platform (codice)
cd cti-platform
git add .
git status  # Verifica che .env non sia incluso
git commit -m "Initial commit: CTI Platform core"
git remote add origin https://github.com/TUO_USERNAME/cti-platform.git
git push -u origin main
```

---

## ⚠️ Verifiche Finali Prima del Push

### 1. Verifica che i file .env NON siano tracciati

```bash
cd "/Users/giovannino/Desktop/test_finale copia/cti-platform"
git check-ignore -v .env backend/.env frontend/.env.local
```

**Output atteso:**
```
.gitignore:23:.env	.env
.gitignore:23:.env	backend/.env
.gitignore:24:.env.local	frontend/.env.local
```

### 2. Verifica i file staged

```bash
git status
```

Assicurati che NON compaiano:
- File `.env` o `.env.local`
- File `.log`
- File `.db` o database
- Cartella `node_modules/`
- File con credenziali o API keys

### 3. Test di sicurezza con git-secrets (Opzionale)

```bash
# Installa git-secrets
brew install git-secrets  # macOS

# Configura
git secrets --install
git secrets --register-aws

# Scansiona il repository
git secrets --scan
```

---

## 📝 Dopo l'Upload su GitHub

### 1. Configura GitHub Secrets (per CI/CD futuro)

Nel repository GitHub, vai su **Settings > Secrets and variables > Actions** e aggiungi:

- `OPENCTI_TOKEN`
- `VT_API_KEY`
- `ABUSEIPDB_API_KEY`
- `POSTGRES_PASSWORD`
- `REDIS_PASSWORD`
- ecc.

### 2. Aggiungi GitHub Security Scanning

Abilita in **Settings > Security > Code security and analysis**:
- ✅ Dependency graph
- ✅ Dependabot alerts
- ✅ Dependabot security updates
- ✅ Secret scanning

### 3. Crea un README accattivante

Il file [README.md](README.md) già presente contiene:
- Panoramica del progetto
- Screenshot/demo
- Istruzioni di setup
- Documentazione API
- Contributi e licenza

### 4. Aggiungi Topics al Repository

Topics consigliati:
```
threat-intelligence, cybersecurity, cti, opencti, cve-monitoring,
security-automation, nodejs, react, nextjs, postgresql
```

---

## 🔐 Best Practices per la Sicurezza

### NON Committare MAI:

❌ File `.env` con credenziali reali
❌ API keys o token di autenticazione
❌ Password o secrets
❌ Database con dati sensibili
❌ File di log con informazioni personali
❌ Certificati SSL (.pem, .key, .crt)

### Committare SEMPRE:

✅ File `.env.example` con placeholder
✅ Documentazione e README
✅ Codice sorgente
✅ File di configurazione (senza secrets)
✅ Script di deployment (senza credenziali)
✅ Test e CI/CD config

### In Caso di Leak Accidentale di Credenziali

Se hai accidentalmente committato credenziali:

1. **REVOCA IMMEDIATAMENTE** le credenziali esposte
2. Genera nuove API keys/password
3. Rimuovi il commit con credenziali:
   ```bash
   git filter-branch --force --index-filter \
   "git rm --cached --ignore-unmatch PATH/TO/FILE" \
   --prune-empty --tag-name-filter cat -- --all

   git push origin --force --all
   ```
4. Considera l'uso di [BFG Repo-Cleaner](https://rtyley.github.io/bfg-repo-cleaner/) per una pulizia più efficace

---

## 📞 Supporto

Se hai domenti o problemi:

1. Verifica la documentazione in [docs/](docs/)
2. Controlla [SECURITY_NOTES.md](SECURITY_NOTES.md)
3. Apri una issue su GitHub

---

## ✅ Riepilogo

Il progetto è stato preparato per GitHub con:

- ✅ File sensibili esclusi dal tracking
- ✅ File `.env.example` documentato
- ✅ Repository git inizializzato
- ✅ File di log enormi rimossi
- ✅ Documentazione completa

**Sei pronto per il push!** 🚀

---

**Generato con [Claude Code](https://claude.com/claude-code)**
