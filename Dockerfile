FROM python:3.11-slim
WORKDIR /app
COPY pyproject.toml requirements.txt ./
COPY contract_evidence ./contract_evidence
RUN pip install --no-cache-dir .[tokenizer]
ENTRYPOINT ["python", "-m", "contract_evidence"]
CMD ["--help"]
