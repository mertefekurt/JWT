# JWT

![JWT cover](assets/readme-cover.svg)

FastAPI JWT auth service with refresh/logout flows.

## Where to look

```text
.gitignore        project file
config.py         project file
exceptions.py     project file
jwt_handler.py    project file
logger.py         project file
```

## Working map

![Workflow diagram](assets/readme-diagram.svg)

## Launch path

```bash
git clone https://github.com/mertefekurt/JWT.git
cd JWT
python -m pip install -r requirements.txt
uvicorn main:app --reload
```

## Notes from the build

- Designed as a focused api contracts repo.
- Keeps setup short.
- Prioritizes readable output over infrastructure.
