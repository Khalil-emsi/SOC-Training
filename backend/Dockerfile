# The API and the worker: same image, different command (see docker-compose.yml).
# Build from the repo root, which holds the scenarios:
#   docker build -f backend/Dockerfile -t soc-backend .
FROM python:3.12-slim

COPY --from=ghcr.io/astral-sh/uv:0.13.10 /uv /bin/uv
ENV UV_LINK_MODE=copy \
    UV_COMPILE_BYTECODE=1 \
    UV_NO_CACHE=1 \
    UV_PYTHON_DOWNLOADS=never \
    PYTHONUNBUFFERED=1 \
    PATH="/srv/backend/.venv/bin:$PATH"

WORKDIR /srv/backend

# Dependencies first: this layer is only rebuilt when they change.
COPY backend/pyproject.toml backend/uv.lock ./
RUN uv sync --locked --no-dev --no-install-project

COPY backend/app ./app
COPY scenarios /srv/scenarios
RUN uv sync --locked --no-dev

# The database volume is mounted on /data and takes its ownership from here.
RUN useradd --system --no-create-home soc && install -d -o soc /data
USER soc

EXPOSE 8000
CMD ["uvicorn", "app.main:create_app", "--factory", "--host", "0.0.0.0", "--port", "8000"]
