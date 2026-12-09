FROM python:3.12-slim
WORKDIR /opt/redprompt
COPY pyproject.toml README.md ./
COPY src ./src
RUN pip install --no-cache-dir ".[anthropic]"
COPY targets ./targets
RUN useradd --create-home redprompt
USER redprompt
ENTRYPOINT ["redprompt"]
CMD ["--help"]
