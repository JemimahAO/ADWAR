# ADWAR — SQL Injection Detection & Incident Response System

**Live demo:** https://adwar-woad.vercel.app

ADWAR is a web-based security tool built with Django that detects SQL injection
attempts using a hybrid approach: regular-expression pattern matching combined
with a machine-learning classifier (TF-IDF features + Random Forest). It also
provides log-file analysis, incident reporting and tracking, and a dashboard
with detection statistics.

## Features

- **User authentication** — register, login, profile pages with avatar upload
- **Single-query detection** — paste a SQL query and get a severity score,
  matched patterns, and ML/regex contribution breakdown
- **Log file analysis** — upload a log file (`mysql_slow.log`, web access logs,
  etc.) and scan every line for injection patterns
- **Incident management** — report suspicious detections as incidents and
  track their status
- **Dashboard** — statistics and recent detections overview
- **ML detection** — pre-trained scikit-learn pipeline stored in
  `sql_detection/models/` (regex fallback if the model files are missing)

## Tech stack

- Python 3.10+, Django 5.2
- scikit-learn, numpy, scipy (ML detection)
- SQLite locally / PostgreSQL via `DATABASE_URL` (e.g. Neon)
- WhiteNoise for static files in production
- Bootstrap-based AdminKit theme

## Project structure

```
adwar_project/        Django project settings & URLs
authentication/       Login, register, profile (avatar upload)
sql_detection/        Detection engine, views, ML utils & models
dashboard/            Stats dashboard
incident_response/    Incident list views
templates/            Project-wide templates
static/               Static assets (AdminKit theme)
media/                User uploads (avatars, analyzed logs) - gitignored
sample_logs/          Sample log files for testing
```

## Local development

```bash
python -m venv venv
# Windows: venv\Scripts\activate   |   Linux/macOS: source venv/bin/activate
pip install -r requirements.txt

cp .env.example .env   # then edit SECRET_KEY / DEBUG if needed

python manage.py migrate
python manage.py createsuperuser
python manage.py runserver
```

Open http://127.0.0.1:8000/ — register an account or log in, then use
**SQL Detection** to analyze queries and **Log Analysis** to scan files.

Sample log files are in `sample_logs/`.

### Configuration (`.env`)

| Variable         | Purpose                                            |
| ---------------- | -------------------------------------------------- |
| `SECRET_KEY`     | Django secret key (required in production)         |
| `DEBUG`          | `True`/`False` — keep `False` in production         |
| `ALLOWED_HOSTS`  | Comma-separated hostnames                          |
| `DATABASE_URL`   | Optional Postgres URL; SQLite is used when unset   |

## ML model

The detector loads `vectorizer.pkl`, `scaler.pkl` and `model.pkl` from
`sql_detection/models/`. These files are committed to the repo so the app works
out of the box.

To retrain from logged detections:

```bash
python manage.py train_model
```

Note: the model was trained on Python 3.10 / scikit-learn 1.7.0 / numpy 2.2.6.
`requirements.txt` pins those versions for pickle compatibility. If the model
fails to load on another environment, the app automatically falls back to
regex-only detection.

## Deployment (Vercel)

The project deploys to Vercel as a Django app — Vercel auto-detects
`manage.py`, runs `collectstatic` during build, and serves static files from
its CDN. `vercel.json` raises the function timeout to 60s and
`pyproject.toml` runs migrations at build time.

### 1. Database

SQLite does not persist on serverless platforms, so use a hosted Postgres
(e.g. [Neon](https://neon.tech), which has a one-click Vercel integration):

1. Create a Neon project and copy the connection string.
2. In the Vercel project → **Settings → Environment Variables**, add:

   ```
   DATABASE_URL=postgres://user:password@host/dbname
   SECRET_KEY=<long-random-string>
   DEBUG=False
   ALLOWED_HOSTS=<your-app>.vercel.app
   ```

### 2. Deploy

Either import the GitHub repo in the Vercel dashboard, or from the project root:

```bash
npm i -g vercel
vercel        # preview deploy
vercel --prod # production deploy
```

### Known limitations on serverless

- **Avatars / media uploads** are not persisted — Vercel's filesystem is
  read-only and ephemeral. Uploads will fail gracefully with an error
  message. For persistent media you would need external storage
  (S3/R2/Blob) via `django-storages`.
- Each serverless cold start loads the ML model, so the first request after
  idle may be slower.

## Useful commands

```bash
python manage.py check                 # system check
python manage.py collectstatic --noinput
python manage.py train_model           # retrain ML model from DB logs
python manage.py createsuperuser       # admin account
```
