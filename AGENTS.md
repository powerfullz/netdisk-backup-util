# Repository Guidelines

## Project Structure & Module Organization
This repository is a Python CLI backup utility with an optional Go decryptor.

- `main.py`: root launcher that forwards to `src/cli.py`.
- `src/`: core application logic (`uploader.py`, `watcher.py`, `checker.py`, `encryption.py`, `utils.py`).
- `src/openapi_client/`: generated Baidu Netdisk SDK code; treat as generated artifacts.
- `tests/`: unit tests (`test_*.py`) and manual test notes in `tests/README.md`.
- `decryptor/`: standalone Go-based high-performance decryptor.
- `demo/`: API/demo scripts and sample upload data.
- `data/`: runtime state (for example `data/.token.json`, `data/failed_uploads.json`).

## Build, Test, and Development Commands
- `python -m pip install -r requirements.txt`: install Python dependencies.
- `python main.py login`: run Device Code OAuth login and cache token.
- `python main.py upload --local demo/uploadtestdata/a.txt --remote a.txt`: upload one file.
- `python main.py watch --config backup_plan.json`: run directory watcher from JSON plan.
- `python -m unittest src/test_all.py`: run all unit tests in `tests/`.
- `docker compose up -d`: run watcher in container (`docker-compose.yml`).
- `cd decryptor && go build`: build the Go decryptor binary.

## Coding Style & Naming Conventions
- Respect `.editorconfig`: tabs for indentation, LF line endings, UTF-8.
- Follow existing Python patterns: `snake_case` for functions/variables, `PascalCase` for classes, explicit type hints where practical.
- Keep CLI flags and config keys consistent with current naming (`--encrypt-filename`, `encrypt_filename`).
- Avoid manual edits in `src/openapi_client/`; regenerate instead when SDK changes are needed.

## Testing Guidelines
- Framework: Python `unittest`.
- Test files must be named `test_*.py`; keep tests focused by module behavior.
- Run `python -m unittest src/test_all.py` before opening a PR.
- For retry/watch flows, follow the manual validation checklist in `tests/README.md`.

## Commit & Pull Request Guidelines
- Follow the repository’s Conventional Commit style seen in history: `feat: ...`, `fix: ...`, `docs: ...`, `chore: ...`.
- Keep commits scoped to one logical change.
- PRs should include:
  - what changed and why,
  - commands/tests you ran,
  - config impact (`.env`, `backup_plan.json`, Docker) if applicable,
  - logs or CLI snippets for behavior changes.
