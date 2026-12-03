# HCMA benchmark — imagen reproducible de la batería.
# Pinear las versiones de dependencias antes de publicar el benchmark (R6).
FROM python:3.11-slim

WORKDIR /benchmark

# Copiar solo lo necesario (el repo completo provee architecture/scripts).
COPY architecture/scripts /benchmark/architecture/scripts
COPY architecture/benchmark /benchmark/architecture/benchmark
COPY docs/benchmark_battery.md /benchmark/docs/benchmark_battery.md

# Dependencias runtime mínimas (stdlib para la primera pasada; ampliar con RAG/embeddings).
# RUN pip install --no-cache-dir -r architecture/benchmark/reproduce/requirements.txt

ENV PYTHONPATH=/benchmark/architecture/scripts:/benchmark/architecture/benchmark

ENTRYPOINT ["python3", "architecture/benchmark/harness.py"]
CMD ["--check-manifest"]
