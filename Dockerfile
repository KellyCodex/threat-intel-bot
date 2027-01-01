FROM python:3.15-slim@sha256:0f67aa500f18586fe4e9bb124c4431661e28e5254fddab76027fc8b8fc751b8a
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
WORKDIR /app
COPY requirements-buttons.txt .
RUN pip install --no-cache-dir --require-hashes -r requirements-buttons.txt
COPY examples/ examples/
COPY threatbot/ threatbot/
# The bot can write to these two folders and nowhere else.
RUN useradd --uid 1000 --create-home bot && mkdir stacks output .threatbot && chown bot output .threatbot
USER bot
HEALTHCHECK --interval=60s --timeout=10s --start-period=20s CMD ["python", "-m", "threatbot", "health"]
ENTRYPOINT ["python", "-m", "threatbot"]
CMD ["serve"]
