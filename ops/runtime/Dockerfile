# Multi-arch (linux/amd64, linux/arm64) canonical runtime image.
# Bundles libllm__agi_AGIKernel.so and libleanshared.so in /usr/local/lib/arkhe
# without requiring `elan` in the production container.
FROM docker.io/library/rust:1.100.1-bookworm AS build
WORKDIR /src
ENV CARGO_BUILD_JOBS=2
COPY . /src
RUN cargo build --release --locked -p arkhe-runtime \
    && mkdir -p /usr/local/lib/arkhe

FROM gcr.io/distroless/cc-debian12:nonroot
ARG ARKHE_AGI_KERNEL_LIB_SRC=ops/runtime/lib
ARG ARKHE_AGI_KERNEL_SHA256=""

COPY --from=build /usr/local/lib/arkhe /usr/local/lib/arkhe
COPY --from=build /src/target/release/arkhe-runtime /usr/local/bin/arkhe-runtime
# Prebuilt Lean 4 v4.32.0 artifacts (libllm__agi_AGIKernel.so + libleanshared.so)
# for the target architecture (x86_64 or aarch64) are mounted/copied into /usr/local/lib/arkhe.
ENV LD_LIBRARY_PATH=/usr/local/lib/arkhe \
    ARKHE_LEAN_LIBDIR=/usr/local/lib/arkhe \
    ARKHE_AGI_KERNEL_LIB=/usr/local/lib/arkhe/libllm__agi_AGIKernel.so \
    ARKHE_AGI_KERNEL_SHA256=${ARKHE_AGI_KERNEL_SHA256} \
    ARKHE_REQUIRE_LEAN_SHARED=1 \
    ARKHE_LISTEN=0.0.0.0:8080

USER 65532:65532
EXPOSE 8080
HEALTHCHECK --interval=10s --timeout=5s --start-period=5s --retries=3 CMD ["/usr/local/bin/arkhe-runtime", "--probe-readyz"]
ENTRYPOINT ["/usr/local/bin/arkhe-runtime"]
