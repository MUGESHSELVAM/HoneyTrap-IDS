HoneyTrap-IDS
================

Minimal public README for the HoneyTrap-IDS project. This repository contains a small Flask-based honeypot/IDS designed for deception and monitoring of suspicious activity.

Setup
-----
1. Create and activate a Python virtual environment (recommended):

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

2. Install dependencies:

```powershell
pip install -r HoneyTrap-IDS/requirements.txt
```

3. Configure environment variables before running (do NOT commit .env files):

- `ADMIN_PASSWORD` — password for the real admin panel (choose a strong value)
- `SECRET_KEY` — Flask secret key

Example (PowerShell):

```powershell
$env:ADMIN_PASSWORD = 'change_me'
$env:SECRET_KEY = 'change_me'
python HoneyTrap-IDS/app.py
```

Sanitization performed
----------------------
- Removed runtime log files and cookie files from the repository.
- Added a project-level `.gitignore` to exclude `.env`, virtual environments, logs and other sensitive files.
- Updated `HoneyTrap-IDS/.env.example` to use placeholder values (do not store secrets in the repo).
- Avoid printing literal credential defaults on startup.

Publishing to GitHub (safe workflow)
-----------------------------------
If this repository has no git history yet, run:

```bash
git init
git add .
git commit -m "chore: initial public release (sanitized)"
git branch -M main
git remote add origin https://github.com/MUGESHSELVAM/HoneyTrap-IDS.git
git push -u origin main
```

If you previously committed secrets in history, use a history-cleaning tool like the BFG Repo-Cleaner or `git filter-repo` to remove them from history before pushing. See GitHub docs for secure removal steps.

License & Notes
---------------
This README is intentionally minimal. Review all files before publishing and ensure no sensitive data remains in commits or file history.
