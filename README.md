# ADWAR — SQL Injection Detection & Incident Response

[![Deploy with Vercel](https://img.shields.io/badge/Deploy%20with-Vercel-black?logo=vercel)](https://adwar-woad.vercel.app)
[![Django](https://img.shields.io/badge/Django-5.2-092E20?logo=django)](https://www.djangoproject.com/)
[![Python](https://img.shields.io/badge/Python-3.10+-3776AB?logo=python)](https://www.python.org/)

ADWAR is a web-based database security platform that detects SQL injection
attempts in queries and log files using a hybrid detection engine:
regular-expression pattern matching combined with a supervised
machine-learning classifier (character n-gram TF-IDF features + Random
Forest). Detected incidents can be reported, tracked, and reviewed on a
dashboard.

**Live demo:** https://adwar-woad.vercel.app

## Features

- **Hybrid SQL injection detection** — regex signatures for known injection
  patterns plus an ML model that scores queries by learned character
  n-grams; results report severity, matched patterns, and per-method scores
- **Single-query analysis** — interactive detection console with optional
  one-click incident reporting
- **Batch log analysis** — upload log files (MySQL slow logs, web access
  logs, generic text) and scan every line; the analyzer auto-detects the log
  format
- **Incident management** — report suspicious findings, assign severity and
  affected systems, and track status through the incident workflow
- **Dashboard** — aggregate detection statistics and recent activity
- **User accounts** — registration, login, and profiles with avatar upload

## Tech stack

| Layer     | Technology                                                        |
| --------- | ----------------------------------------------------------------- |
| Backend   | Django 5.2 (Python 3.10+)                                         |
| ML        | scikit-learn — TF-IDF vectorizer, StandardScaler, RandomForest    |
| Database  | PostgreSQL (Neon / Lakebase) via `dj-database-url`; SQLite fallback |
| Storage   | S3-compatible object storage (Neon Object Storage) via django-storages |
| Frontend  | Django templates, Bootstrap 5 (AdminKit theme), vanilla JS        |
| Hosting   | Vercel serverless (WSGI/ASGI), WhiteNoise static assets           |

## Project structure

```
adwar_project/          Django project configuration (settings, URLs, WSGI/ASGI)
authentication/         Registration, login, profile & avatar handling
dashboard/              Detection statistics dashboard
incident_response/      Incident listing views
sql_detection/          Detection engine, views, ML utilities, models
  models/               Trained model artifacts (vectorizer/scaler/model .pkl)
  management/commands/  train_model, init_patterns management commands
templates/              Project-wide templates
static/                 Static assets (AdminKit theme, custom CSS)
sample_logs/            Sample log files for testing the analyzer
media/                  Local media root (gitignored; object storage in prod)
```

## Getting started

### Prerequisites

- Python 3.10+
- pip

### Installation

```bash
python -m venv venv
# Windows:  venv\Scripts\activate
# Linux/macOS: source venv/bin/activate

pip install -r requirements.txt
cp .env.example .env
```

Edit `.env` and set `SECRET_KEY` to a long random string.

### Database setup

By default the app uses SQLite (`db.sqlite3`). To use PostgreSQL instead,
set `DATABASE_URL` in `.env`:

```
DATABASE_URL=postgres://user:password@host:5432/dbname
```

Apply migrations and create an admin account:

```bash
python manage.py migrate
python manage.py createsuperuser
```

### Run the development server

```bash
python manage.py runserver
```

The app is available at http://127.0.0.1:8000/ — register an account or log in
to access the detection console. Sample logs for the analyzer are in
`sample_logs/`.

## Configuration

All configuration is environment-driven (see `.env.example`):

| Variable           | Description                                             | Default                    |
| ------------------ | ------------------------------------------------------- | -------------------------- |
| `SECRET_KEY`       | Django secret key — required in production              | insecure dev fallback      |
| `DEBUG`            | Debug mode                                              | `False`                    |
| `ALLOWED_HOSTS`    | Comma-separated allowed hostnames                       | `localhost,127.0.0.1`      |
| `DATABASE_URL`     | PostgreSQL connection string (SQLite when unset)        | —                          |
| `AWS_ENDPOINT_URL_S3` | S3-compatible endpoint; enables object storage       | unset (local filesystem)   |
| `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY` / `AWS_REGION` / `AWS_S3_BUCKET_NAME` | Object storage credentials | —            |

On Vercel, `VERCEL_URL` and `VERCEL_PROJECT_PRODUCTION_URL` are added to
`ALLOWED_HOSTS` automatically.

## Media storage

User uploads (avatars, analyzed log files) are stored via `django-storages`:

- **Local development** — files are written to `media/` on disk.
- **Production** — when `AWS_ENDPOINT_URL_S3` is set, uploads go to an
  S3-compatible bucket (Neon Object Storage). Objects in the `adwar-media`
  bucket are `public_read`, so avatars are served at plain HTTPS URLs.

The bucket is declared in `neon.ts` and provisioned with `neon deploy`, so it
branches together with the database.

## Machine-learning model

The detector loads `vectorizer.pkl`, `scaler.pkl`, and `model.pkl` from
`sql_detection/models/` (committed to the repository). The model is a
scikit-learn `Pipeline` — character n-gram `TfidfVectorizer` →
`StandardScaler` → `RandomForestClassifier` — trained on logged detections.

Retrain from accumulated detection logs:

```bash
python manage.py train_model
```

The pickled artifacts were produced with Python 3.10 / scikit-learn 1.7.0 /
numpy 2.2.6; `requirements.txt` pins those versions for compatibility. If the
model fails to load in an environment, the detector falls back to regex-only
mode automatically.

## Deployment

The app deploys to Vercel as a Django application — Vercel auto-detects
`manage.py`, installs `requirements.txt`, runs `collectstatic`, and serves
static files from its CDN.

### Database

SQLite does not persist on serverless platforms. Use a hosted PostgreSQL
database (the demo uses [Neon](https://neon.tech)):

1. Create a Neon project and copy the pooled connection string.
2. In Vercel → Project → **Settings → Environment Variables**, add
   `DATABASE_URL`, `DATABASE_URL_UNPOOLED`, `SECRET_KEY`, `DEBUG=False`, and
   the `AWS_*` object-storage variables.
3. `vercel.json` runs `manage.py migrate` during the build using the direct
   (unpooled) connection.

### Deploy

```bash
vercel          # preview deployment
vercel --prod   # production deployment
```

Or connect the GitHub repository in the Vercel dashboard for automatic
deployments on every push to `main`.

## Management commands

```bash
python manage.py check                  # Django system check
python manage.py collectstatic --noinput
python manage.py migrate                # apply database migrations
python manage.py createsuperuser        # create an admin user
python manage.py train_model            # retrain the ML detector
```

## Project status

- REST-ish JSON endpoints for detection, log analysis, incident reporting,
  and status updates under `/sql_detection/`
- Admin site at `/admin/`
- Auth flows under `/` (login/register) and `/profile/`
