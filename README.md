# JWT

<div align="center">

![JWT banner](https://capsule-render.vercel.app/api?type=waving&color=timeGradient&height=180&section=header&text=JWT&fontSize=60&fontAlignY=38&desc=FastAPI%20JWT%20authentication%20service%20with%20refresh%20tokens%2C%20logout%2C%20profile%20updates%2C%20and%20request%20logging&descAlignY=58&descSize=17)

![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-JWT%20Auth-009688?style=for-the-badge&logo=fastapi&logoColor=white)
![JOSE](https://img.shields.io/badge/JWT-python--jose-111827?style=for-the-badge&logo=jsonwebtokens&logoColor=white)

</div>

JWT is a FastAPI authentication service that demonstrates access tokens, refresh tokens, token revocation, profile updates, password changes, and request logging. It is a compact reference project for learning secure API session flows.

![Code snapshot](assets/code-snapshot.png)

## Features

- User registration and login
- Access and refresh token creation
- Refresh-token rotation
- Logout with token blacklist support
- Current-user profile endpoint
- Profile update, password change, and account deletion flows
- Request ID and processing-time middleware
- Configurable CORS and trusted-host middleware

## Quick Start

```bash
git clone https://github.com/mertefekurt/JWT.git
cd JWT
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
uvicorn main:app --reload
```

Open:

```text
http://127.0.0.1:8000/docs
```

## API Map

| Method | Path | Purpose |
| --- | --- | --- |
| `POST` | `/register` | Create a user |
| `POST` | `/login` | Issue access and refresh tokens |
| `POST` | `/refresh` | Rotate refresh token and issue a new access token |
| `POST` | `/logout` | Revoke the current token |
| `GET` | `/users/me` | Read the current profile |
| `PUT` | `/users/me` | Update profile fields |
| `POST` | `/users/me/change-password` | Change password |
| `GET` | `/users/me/activity` | Inspect account activity |
| `DELETE` | `/users/me` | Delete the current account |

## Project Structure

```text
main.py             FastAPI app, routes, and middleware
jwt_handler.py      Token creation, hashing, and verification
token_blacklist.py  Revoked token tracking
repository.py       In-memory user repository
models.py           Pydantic schemas
config.py           Runtime settings
logger.py           Request and auth logging helpers
```

## Security Notes

Use a strong `SECRET_KEY`, configure trusted hosts, and replace the in-memory repository before production use.
