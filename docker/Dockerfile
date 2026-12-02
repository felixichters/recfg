# Compile/ground-truth image for recfg.
# Always built for linux/amd64 (emulated on Apple Silicon, native on the cluster).
# Toolchain is pinned to Debian bookworm (GCC 12.2, Clang 14) to match the bits dataset.
FROM --platform=linux/amd64 debian:bookworm-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc g++ clang binutils \
    make cmake ninja-build meson autoconf automake libtool pkg-config \
    python3 python3-venv python-is-python3 \
    ca-certificates curl git file \
    && rm -rf /var/lib/apt/lists/*

# uv for the Python side (capstone, pyelftools, ...)
RUN curl -LsSf https://astral.sh/uv/install.sh | sh
ENV PATH="/root/.local/bin:${PATH}"
# Keep the project venv inside the container so it never clashes with the host (macOS) venv
ENV UV_PROJECT_ENVIRONMENT=/opt/venv

# Record toolchain versions inside the image for provenance
RUN { gcc --version | head -1; clang --version | head -1; as --version | head -1; } > /etc/recfg-toolchain.txt

WORKDIR /work
