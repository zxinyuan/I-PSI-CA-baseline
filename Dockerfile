# Fully pinned, from-scratch reproduction: OS, toolchain, and the three
# emp-toolkit dependencies at the exact commits scripts/setup_deps.sh pins.
# Build:  docker build -t gc2pc .
# Run:    docker run --rm -it gc2pc   (drops into a shell with everything
#         built under /gc2pc/build; see README.md for how to run the demo
#         across two containers on a user-defined network for a real
#         client/server split instead of one localhost process pair).
FROM ubuntu:22.04

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential cmake git libssl-dev ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /gc2pc
COPY . .

RUN bash scripts/setup_deps.sh
RUN cmake -S . -B build -DCMAKE_PREFIX_PATH=/gc2pc/deps/local -DCMAKE_BUILD_TYPE=Release \
    && cmake --build build -j"$(nproc)"
RUN bash tests/run_demo.sh --variant set --size 16
RUN bash tests/run_demo.sh --variant bloom --size 256

CMD ["/bin/bash"]
