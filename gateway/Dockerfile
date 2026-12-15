FROM python:3.13-alpine
WORKDIR /app
COPY lib /app/lib
COPY gateway/policy_eval.py /app/policy_eval.py
COPY gateway/server.py /app/server.py
RUN mkdir -p /var/log/openshell
CMD ["python3", "-u", "/app/server.py"]
