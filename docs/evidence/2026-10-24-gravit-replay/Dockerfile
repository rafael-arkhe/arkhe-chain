FROM 0f65c70efd46927afd01a86aa27d7b49e5e84e1189cce56587e2874c96521979
USER 0:0
RUN set -eux; \
    getent group 10001 >/dev/null || groupadd --gid 10001 gravit; \
    getent passwd 10001 >/dev/null || useradd --uid 10001 --gid 10001 --home-dir /work --shell /usr/sbin/nologin --no-create-home gravit; \
    mkdir -p /opt/replay /work /out; \
    chown -R 10001:10001 /opt/replay /work /out
COPY --chown=10001:10001 gravit_replay.py test_gravit_replay.py trusted-context.json /opt/replay/
COPY --chown=10001:10001 fixtures /opt/replay/fixtures/
WORKDIR /work
USER 10001:10001
ENTRYPOINT ["python", "-I", "/opt/replay/gravit_replay.py"]
CMD []
