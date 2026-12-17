# MCPloit — zero-dependency, so a slim base is all we need.
FROM python:3.12-slim
WORKDIR /opt/mcploit
COPY . /opt/mcploit
RUN python3 -m pip install --no-cache-dir -e .
# Drop to a non-root user; MCPloit only ever acts on authorized targets you pass it.
RUN useradd -m mcploit && chown -R mcploit:mcploit /opt/mcploit
USER mcploit
ENTRYPOINT ["mcploit"]
CMD ["--help"]
