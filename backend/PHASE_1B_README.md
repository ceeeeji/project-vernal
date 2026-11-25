# Phase 1B: PostgreSQL connection (Vernal security backend)

**No frontend files are changed. No user, vault, or monitoring tables are created yet.**

## Create a limited database role and database (pgAdmin 4)

1. Open pgAdmin, connect to your local PostgreSQL server.
2. Expand **Login/Group Roles** > right-click > **Create > Login/Group Role...**
   - General > Name: `vernal_app`
   - Definition > Password: choose a new, strong, unique password. Do NOT use your postgres superuser password.
   - Privileges > **Can login?** Yes; **Superuser?**, **Create databases?**, **Create roles?** No.
   - Save.
3. Right-click **Databases** > **Create > Database...**
   - Database: `vernal_db`
   - Owner: `vernal_app`
   - Save.

This is a LOCAL DEVELOPMENT account. In production, database privileges should be tightened further.

## Install the patch

Copy its `backend` folder contents into the existing project `vernal/backend`, merging (not replacing) directories. It adds `app/config.py`, `app/database.py`, `app/check_db.py`, `tests/test_database.py`, `PHASE_1B_README.md` and `.gitignore`, and updates `.env.example`.

## Configure the local password

In `vernal/backend`, copy `.env.example` to `.env`. Edit only your local `.env` and replace `DB_PASSWORD` with the password you chose in pgAdmin. Do NOT post that password or `.env` in chat, and do not commit it to Git.

## Test in the activated backend terminal

```bat
python -m pytest -q
python -m app.check_db
```

Expected: all unit tests pass and `Database connection OK.` appears.

If FastAPI is already running, it may stay running; this phase does not change its existing `/api/health` endpoint. `app.check_db` is run in a SECOND terminal because Uvicorn occupies the first.

## Security scope

- Connection parameters are read from a local untracked file.
- No database password appears in source, terminal error details, or Git examples.
- Separate application role is not a PostgreSQL superuser.
- SQLAlchemy performs a read-only `SELECT 1` connection test.
- This phase does **not** claim any of the 13 instructor protections are fully verified.
