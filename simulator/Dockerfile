FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app
RUN useradd --create-home --uid 10002 simulator
COPY --chown=simulator:simulator simulator.py .
USER simulator

CMD ["python", "simulator.py"]
