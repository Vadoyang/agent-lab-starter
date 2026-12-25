FROM python:3.12-slim
COPY weak.py probe.py runner.py artex.py ui.py users.py gate.py /srv/
USER 65534:65534
ENV PYTHONUNBUFFERED=1
CMD ["python", "/srv/weak.py"]
