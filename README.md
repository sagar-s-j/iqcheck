# IQ Test Website

A static IQ Test website with authenticated participants, score history, leaderboard, per-question countdowns, animated results, and an admin dashboard for managing submissions and custom questions.

## Run locally

```bash
python3 server.py
```

Open `http://localhost:8000`.

## Admin

Open `/admin.html`. The preview default password is `admin123`; set `ADMIN_PASSWORD` before production use.

## Main routes

- `/index.html` — landing page
- `/levels.html` — IQ Test levels
- `/auth.html` — participant registration/login
- `/leaderboard.html` — best participant scores
- `/admin.html` — submissions and question management
- `/quiz.html?level=general&tier=beginner` — IQ Test

The Python backend uses SQLite for users, submissions, and custom questions.
