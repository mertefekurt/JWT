# JWT

A FastAPI project for learning how JSON Web Tokens work: login, refresh, logout, and token revocation.

## Run

```bash
git clone https://github.com/mertefekurt/JWT.git
cd JWT
python -m pip install -r requirements.txt
uvicorn main:app --reload
```

Open http://127.0.0.1:8000/docs to try the API.

## How it works

1. `POST /register` creates a user. Usernames are letters and digits only; passwords need at least eight characters with upper case, lower case, and a digit.
2. `POST /login` returns a short-lived access token and a longer-lived refresh token.
3. `POST /refresh` exchanges a refresh token for new tokens.
4. `POST /logout` puts the access token on a blacklist, so it stops working before it expires.

Signed-in users can also read and update their profile, change their password, view their activity, and delete their account under `/users/me`.

## Code

- [jwt_handler.py](jwt_handler.py): create and verify tokens
- [token_blacklist.py](token_blacklist.py): revoke tokens
- [repository.py](repository.py): store users
- [main.py](main.py): routes

## Limitations

Users are kept in memory and disappear when the server restarts. Set `SECRET_KEY` before running it anywhere public. This is a learning project, not a production authentication service.
