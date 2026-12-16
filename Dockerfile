# TetraScribe toolbox: the verifier and every command around it (explain, coverage, pack, from-logs, watch, diff,
# guard, ci, the REST API). No model is inside; /v1/generate and from-logs --server call one you run elsewhere.
#
#   docker build -t tetrascribe-toolbox .
#   docker run --rm -p 8000:8000 tetrascribe-toolbox                                # REST API, docs at http://127.0.0.1:8000/docs
#   docker run --rm -v "$PWD:/work" tetrascribe-toolbox explain policy.yaml          # any toolbox command
#   docker run --rm -p 8000:8000 tetrascribe-toolbox serve --host 0.0.0.0 --server http://host.docker.internal:8080/v1
#
# The API has no authentication. Publish the port on 127.0.0.1 (-p 127.0.0.1:8000:8000) or put a proxy in front.
# host.docker.internal resolves on Docker Desktop; on Linux add --add-host=host.docker.internal:host-gateway.
# The image was not built when this file was written (no Docker on that machine): the commands above are untested.
# What is tested (tests/test_toolbox.py): every toolbox command runs with only the packages installed below.

FROM python:3.12-slim AS build
WORKDIR /src
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN pip wheel --no-cache-dir --no-deps --wheel-dir /wheels .

FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    TETRASCRIBE_COOKBOOK=/opt/tetrascribe/cookbook
# Only what the toolbox imports. pandas, pyarrow and python-dotenv are core dependencies of the package for its data and
# evaluation code, and are left out on purpose to keep the image small; tests/test_toolbox.py runs every toolbox
# command with them blocked.
COPY --from=build /wheels /wheels
RUN pip install --no-deps /wheels/*.whl \
 && pip install "pyyaml>=6.0" "jsonschema>=4.20" "rich>=13" "typer>=0.12" "fastapi>=0.110" "uvicorn>=0.29" \
 && rm -rf /wheels \
 && useradd --create-home --uid 10001 --shell /usr/sbin/nologin tetrascribe
COPY cookbook/ /opt/tetrascribe/cookbook/
USER 10001
WORKDIR /work
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
  CMD ["python", "-c", "import sys, urllib.request; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=4).status == 200 else 1)"]
ENTRYPOINT ["tetrascribe-toolbox"]
CMD ["serve", "--host", "0.0.0.0", "--port", "8000"]
