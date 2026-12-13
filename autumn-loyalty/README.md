# Autumn Coffee — Loyalty & Table Ordering PWA

## Local Setup & Run
```bash
pip install -r requirements.txt
python app.py
```

## Deploy to Railway (with Persistent SQLite)
1. Push this `autumn-loyalty` folder to a GitHub repository and create a new Railway project from it.
2. In your Railway service, attach a **Volume** with Mount Path `/data`.
3. Add these **Variables** in Railway:
   - `DB_PATH=/data/loyalty.db`
   - `SECRET_KEY=<any-long-random-string>`
   - `STAFF_PIN=1234` (change to your preferred staff PIN)
   - `WAITER_PIN=5678` (change to your preferred waiter PIN)
   - `HTTPS=1`
4. Railway will automatically detect `railway.toml` and `Procfile` and launch with Gunicorn (`-w 1 --threads 4`).

## Default PINs (Local)
- **Staff PIN:** `1234` (`STAFF_PIN`)
- **Waiter PIN:** `5678` (`WAITER_PIN`; Staff PIN also unlocks Waiter Terminal)
