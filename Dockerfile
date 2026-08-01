# ============================================================
# Stage 1: Build
# ============================================================
FROM ubuntu:22.04 AS builder

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    gcc \
    g++ \
    cmake \
    libmariadb-dev \
    libssl-dev \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /build

# Kaynak kodu kopyala
COPY CMakeLists.txt .
COPY src/ src/
COPY include/ include/

# Release modunda derle
RUN cmake -B build -DCMAKE_BUILD_TYPE=Release \
    && cmake --build build --parallel "$(nproc)"

# ============================================================
# Stage 2: Runtime
# ============================================================
FROM ubuntu:22.04 AS runtime

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
    libmariadb3 \
    libssl3 \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Sadece binary'yi kopyala
COPY --from=builder /build/build/LicenseServer .

# config/ dizini runtime'da volume olarak mount edilecek
RUN mkdir -p config logs

EXPOSE 7890

ENTRYPOINT ["./LicenseServer"]
