FROM python:3.11
WORKDIR /app
COPY . .
RUN pip install flask pyyaml
ENV DB_PASSWORD=hardcoded_docker_password
EXPOSE 22 80 443
USER root
CMD ["python", "app.py"]
