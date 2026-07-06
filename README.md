# JWT

JWT authentication service built with FastAPI.

![JWT cover](assets/readme-cover.svg)

## Run

```bash
git clone https://github.com/mertefekurt/JWT.git
cd JWT
python -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
uvicorn main:app --reload
```

## Endpoint map

register, login, refresh, logout, profile read/update, password change, activity lookup, and account deletion.

## Main files

```text
main.py             routes and middleware
jwt_handler.py      token work
token_blacklist.py  logout tracking
repository.py       user store
logger.py           auth/request logging
```
