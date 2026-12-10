FROM python:3.12-slim
WORKDIR /srv/fixture
ENV PYTHONDONTWRITEBYTECODE=1
COPY fixture-worker.py rian-v2-agent.py rian_mail_index.py tenant-artifact-agent.py ./
USER 65534:65534
CMD ["python","-B","fixture-worker.py"]
