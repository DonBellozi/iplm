FROM python:3.13-slim
WORKDIR /app
COPY app.py validator.py .
RUN mkdir /data && chown 10001:10001 /data
USER 10001:10001
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
EXPOSE 80
CMD ["python", "app.py"]
