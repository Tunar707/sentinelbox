FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app
RUN useradd --create-home --uid 10003 collector
COPY --chown=collector:collector parser.py collector.py ./
USER collector

CMD ["python", "collector.py"]
