FROM python:3.12-slim

RUN apt-get update && apt-get install -y --no-install-recommends curl ca-certificates libgomp1 && rm -rf /var/lib/apt/lists/*

# llama.cpp CPU build, pinned to the same release we evaluated with
ARG LLAMA_TAG=b13304
RUN mkdir -p /opt/llama && curl -fsSL -o /tmp/llama.tgz \
      https://github.com/ggml-org/llama.cpp/releases/download/${LLAMA_TAG}/llama-${LLAMA_TAG}-bin-ubuntu-x64.tar.gz \
    && tar -xzf /tmp/llama.tgz -C /opt/llama && rm /tmp/llama.tgz \
    && ln -s "$(dirname "$(find /opt/llama -name llama-server -type f | head -1)")" /opt/llama/bin

RUN useradd -m -u 1000 user
USER user
ENV HOME=/home/user PATH=/home/user/.local/bin:$PATH PYTHONUNBUFFERED=1 \
    LD_LIBRARY_PATH=/opt/llama/bin
WORKDIR /home/user/app

COPY --chown=user requirements.txt .
RUN pip install --no-cache-dir --user -r requirements.txt
COPY --chown=user . .
RUN pip install --no-cache-dir --user --no-deps ./pkg

EXPOSE 7860
CMD ["bash", "start.sh"]
