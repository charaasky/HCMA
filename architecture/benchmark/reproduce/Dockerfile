# HCMA benchmark — imagen reproducible de la batería (R6).
# Base fijada por DIGEST (multi-arch manifest list de python:3.11-slim, 2026-12-06):
#   docker buildx imagetools inspect python:3.11-slim   # para actualizar el digest
FROM python:3.11-slim@sha256:7032841967d07aa3353905945dc186901c89b6b319c61425f4439f677a4a8a34

WORKDIR /benchmark

COPY architecture/scripts /benchmark/architecture/scripts
COPY architecture/benchmark /benchmark/architecture/benchmark
COPY hcma /benchmark/hcma
COPY docs /benchmark/docs

RUN pip install --no-cache-dir -r architecture/benchmark/reproduce/requirements.txt

# architecture/scripts/* son shims que re-exportan desde hcma._core; /benchmark hace importable `hcma`.
ENV PYTHONPATH=/benchmark:/benchmark/architecture/scripts:/benchmark/architecture/benchmark

# Para el LLM real (B0/B1/B2): montar llm_config.json + ~/.keys/llm_config.key y setear
# HCMA_BENCH_MODEL (default google/gemini-3.8-flash). Sin key, B0/B1/B2 caen al simulador.
# B3 (gate) y verify son deterministas y NO requieren LLM.
ENTRYPOINT ["python3", "architecture/benchmark/harness.py"]
CMD ["--check-manifest"]
