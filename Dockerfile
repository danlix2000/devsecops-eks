# The lock script supplies a reviewed digest-pinned BASE_IMAGE.
ARG BASE_IMAGE
FROM ${BASE_IMAGE} AS runtime
# This musl release fixes a vulnerability that the base image still contains. See docs/DEPENDENCIES.md.
ARG MUSL_VERSION=1.2.6-r9
ADD --checksum=sha256:abd5638563409610d200098550575d482d8d8da2115052659beed0a4d905f688 \
  https://dl-cdn.alpinelinux.org/alpine/v3.25/main/x86_64/musl-${MUSL_VERSION}.apk /updates/
# Keep only the interpreter and the libraries the application loads. See docs/DEPENDENCIES.md.
# Use apk for system packages so its database still matches the files that Trivy inventories.
# Compile the standard library because the read-only container cannot cache bytecode at startup.
RUN set -eu; cd /usr/local/lib/python3.13; \
  installed="$(apk info -ve musl)"; \
  if [ "$(apk version -t "${installed#musl-}" "$MUSL_VERSION")" != '<' ]; then \
    echo 'Remove the musl update because the base image already includes it' >&2; exit 1; fi; \
  rm -r ensurepip site-packages/pip site-packages/pip-*.dist-info /usr/local/bin/pip*; \
  for module in _ctypes _ctypes_test _curses _curses_panel _dbm _elementtree _gdbm _hashlib \
    _sqlite3 _ssl _tkinter _uuid pyexpat readline; do rm lib-dynload/"$module".cpython-*.so; done; \
  python -m compileall -q .; \
  apk add --no-cache --no-network alpine-baselayout-data libbz2 "/updates/musl-$MUSL_VERSION.apk" xz-libs zlib; \
  rm -r /updates; \
  apk del --no-network ca-certificates; \
  cd /; rm -f $(busybox --list-full | grep -vx bin/sh); \
  apk del --no-network .python-rundeps alpine-baselayout apk-tools busybox musl-utils tzdata

# Copy the reduced file system into new layers so that the image does not distribute the removed files.
FROM scratch AS release
COPY --from=runtime / /
ARG APP_VERSION=local
ENV PATH=/usr/local/bin LANG=C.UTF-8
ENV APP_VERSION=${APP_VERSION} PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY --chown=0:0 --chmod=0444 app/*.py /app/
USER 10001:10001
EXPOSE 8080
HEALTHCHECK --interval=15s --timeout=3s --start-period=10s --retries=3 \
  CMD ["python", "-I", "-c", "from urllib.request import urlopen; urlopen('http://127.0.0.1:8080/healthz', timeout=2).close()"]
CMD ["python", "/app/server.py"]
