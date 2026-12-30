FROM gcc:14-bookworm AS guard
COPY guard.c /
RUN gcc -static -Os -o /observe /guard.c

FROM cowrie/cowrie:3.1.14
COPY --from=guard /observe /observe
COPY --chown=999:999 etc/cowrie.cfg etc/userdb.txt etc/
COPY --chown=999:999 src/cowrie/commands/ src/cowrie/commands/
COPY patch.py /patch.py
RUN ["python3", "/patch.py"]
ENTRYPOINT ["/observe", "/cowrie/cowrie-env/bin/python3"]
CMD ["/cowrie/cowrie-env/bin/twistd", "-n", "--umask=0022", "--pidfile=", "--logger", "cowrie.python.logfile.stdoutLogger", "cowrie"]
