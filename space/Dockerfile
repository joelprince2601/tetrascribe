# TetraScribe live: the released model on llama.cpp (the build the CPU evaluation uses), the verifier, and a web page.
# TETRASCRIBE_REF picks the commit of the tetrascribe package; scripts/build_live_space.py --ref writes it here.
FROM python:3.12-slim-bookworm

ARG LLAMA_BUILD=b13304
ARG LLAMA_SHA256=d7de277f65d7238fd8751d9e784e20a87e6db1b2c89204f0d042378ad310c805
ARG TETRASCRIBE_REPO=https://github.com/joelprince2601/tetrascribe
ARG TETRASCRIBE_REF=main

# llama-server needs glibc 2.34+, libstdc++ with GLIBCXX_3.4.30, OpenSSL 3 and libgomp (read from the binaries' ELF headers)
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl libgomp1 libstdc++6 libssl3 \
    && rm -rf /var/lib/apt/lists/*

# llama.cpp Linux x64 CPU release, checked against the sha256 GitHub publishes for the asset
RUN curl -fsSL -o /tmp/llama.tgz \
      "https://github.com/ggml-org/llama.cpp/releases/download/${LLAMA_BUILD}/llama-${LLAMA_BUILD}-bin-ubuntu-x64.tar.gz" \
    && echo "${LLAMA_SHA256}  /tmp/llama.tgz" | sha256sum -c - \
    && mkdir -p /opt/llama && tar -xzf /tmp/llama.tgz -C /opt/llama --strip-components=1 && rm /tmp/llama.tgz \
    && test -x /opt/llama/llama-server

RUN useradd -m -u 1000 user
USER user
ENV HOME=/home/user PATH=/home/user/.local/bin:$PATH PYTHONUNBUFFERED=1 HF_HUB_DISABLE_TELEMETRY=1 \
    LD_LIBRARY_PATH=/opt/llama LLAMA_SERVER=/opt/llama/llama-server LLAMA_BUILD=${LLAMA_BUILD} \
    MODEL_DIR=/home/user/models BOOT_STATE=/tmp/tetrascribe_boot.json TETRASCRIBE_REF=${TETRASCRIBE_REF}
WORKDIR /home/user/app

COPY --chown=user requirements.txt .
RUN pip install --no-cache-dir --user -r requirements.txt
# the tetrascribe package (verifier, read-back, guard, diff) from GitHub at the given commit
RUN pip install --no-cache-dir --user "${TETRASCRIBE_REPO}/archive/${TETRASCRIBE_REF}.tar.gz"
COPY --chown=user . .

EXPOSE 7860
CMD ["bash", "start.sh"]
