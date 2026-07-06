# JWT

![JWT cover](assets/readme-cover.svg)

A FastAPI JWT authentication service with access tokens, refresh tokens, logout, profile updates, request logging, and account activity endpoints.

## Run locally

```bash
git clone https://github.com/mertefekurt/JWT.git
cd JWT
python -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
uvicorn main:app --reload
```

## Endpoints

- `POST /register`
- `POST /login`
- `POST /refresh`
- `POST /logout`
- `GET /users/me`
- `PUT /users/me`
- `POST /users/me/change-password`
- `GET /users/me/activity`

## Project map

```text
main.py             API routes and middleware
jwt_handler.py      token creation and verification
token_blacklist.py  logout token tracking
repository.py       in-memory user store
models.py           request and response models
logger.py           auth and request logging
```
