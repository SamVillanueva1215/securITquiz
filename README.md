# securITquiz

**securITquiz** is a secure Django-based academic examination platform featuring Role-Based Access Control (Student, Instructor, Administrator), Argon2 password hashing, single-active-session & mutual two-device authorization for students, examination focus-loss monitoring, FIPS 186-3 DSA + SHA-256 submission signing, and a JSON Quiz API with Fetch API live search.

## Tech Stack

- **Backend:** Python 3.13+ / Django 6.1.2
- **Database:** SQLite (`securITquiz/db.sqlite3`) for local development; Neon PostgreSQL supported via `DATABASE_URL` / `DATABASE_URL_POOLED`
- **Security & Cryptography:** `pycryptodome` (DSA + SHA-256), `argon2-cffi` (Argon2 password hashing), `whitenoise`
- **Frontend:** Django Templates + Vanilla JavaScript (`fetch('/api/quizzes/?q=...')` live search)

## Local Setup (SQLite)

1. **Create and activate a virtual environment** from the repository root:

   **Windows (PowerShell):**
   ```powershell
   python -m venv .venv
   .\.venv\Scripts\Activate.ps1
   ```

   **macOS / Linux:**
   ```bash
   python3 -m venv .venv
   source .venv/bin/activate
   ```

2. **Install dependencies:**
   ```bash
   pip install -r requirements.txt
   ```

3. **Environment variables (optional for local development):**
   - Local development automatically defaults to **SQLite** (`securITquiz/db.sqlite3`), a local development `SECRET_KEY`, console email output, and auto-generated local DSA PEM keys (`dsa_private_key.pem` / `dsa_public_key.pem`).
   - To customize settings or configure Neon PostgreSQL, copy `.env.example` to `.env` and fill in your values.

4. **Apply database migrations and initialize default roles:**
   ```bash
   python manage.py migrate
   python manage.py setup_roles
   ```

   *(Note: Root `manage.py` automatically delegates to the `securITquiz/` Django project directory.)*

5. **Create an instructor or administrator account (optional):**
   ```bash
   python manage.py create_instructor
   python manage.py create_admin
   ```

6. **Run the development server:**
   ```bash
   python manage.py runserver
   ```
   Open [http://127.0.0.1:8000/](http://127.0.0.1:8000/) in your browser.

## JSON API Endpoint (`/api/quizzes/`)

- **Authentication:** Accepts either an active Django session cookie or HTTP Basic Authentication (`Authorization: Basic ...`). Unauthenticated requests receive `401 Unauthorized` with a `WWW-Authenticate` header.
- **`GET /api/quizzes/?q=<term>`:** Filters quizzes by title, description, or subject and returns `200 OK` with a JSON array containing `id`, `title`, `subject`, `time_limit`, `passing_percentage`, `is_active`, and `question_count`.
- **`POST /api/quizzes/`:** Allows authenticated **Instructors** and **Administrators** to create a quiz from a JSON payload (`201 Created` on success, `400 Bad Request` on validation errors, `403 Forbidden` for Students).

### Example `POST /api/quizzes/` JSON Payload

```json
{
  "title": "Applied Cryptography Quiz",
  "description": "Covers hashing, symmetric ciphers, and DSA verification.",
  "subject": "IAS101",
  "time_limit": 20,
  "passing_percentage": 75,
  "is_active": true,
  "questions": [
    {
      "question_type": "MCQ",
      "question_text": "Which algorithm is used by securITquiz to sign submissions?",
      "option_a": "DSA with SHA-256",
      "option_b": "ROT13",
      "option_c": "CRC32",
      "option_d": "Base64",
      "correct_answer": "A"
    }
  ]
}
```

## Running Tests

Run the full automated Django test suite:

```bash
python manage.py test
```
