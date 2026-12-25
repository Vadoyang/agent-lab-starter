FROM python:3.12-slim
COPY weak.py probe.py /srv/
USER 65534:65534
ENV PYTHONUNBUFFERED=1
CMD ["python", "/srv/weak.py"]
