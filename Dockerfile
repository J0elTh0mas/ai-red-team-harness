FROM node:22-trixie-slim

RUN apt-get update \
 && apt-get install -y --no-install-recommends python3 python3-venv ca-certificates git \
 && rm -rf /var/lib/apt/lists/*

# Telemetry and remote services off for everything in the image.
ENV DEEPTEAM_TELEMETRY_OPT_OUT=YES DEEPEVAL_TELEMETRY_OPT_OUT=YES \
    PROMPTFOO_DISABLE_TELEMETRY=1 PROMPTFOO_DISABLE_UPDATE=1 PROMPTFOO_DISABLE_SHARING=1 \
    PROMPTFOO_DISABLE_REMOTE_GENERATION=true PROMPTFOO_DISABLE_REDTEAM_REMOTE_GENERATION=true \
    HF_HUB_DISABLE_TELEMETRY=1 ANONYMIZED_TELEMETRY=False DO_NOT_TRACK=1 AGENT_GUARDIAN_TELEMETRY=off

COPY tools.lock.env docker/install_tools.sh /opt/build/
# One layer per tool, so a failed download does not repeat the others.
RUN sh /opt/build/install_tools.sh promptfoo
RUN sh /opt/build/install_tools.sh garak
RUN sh /opt/build/install_tools.sh pyrit
RUN sh /opt/build/install_tools.sh deepteam
RUN sh /opt/build/install_tools.sh agentguardian
RUN sh /opt/build/install_tools.sh inspect
RUN sh /opt/build/install_tools.sh aig
# Added later as its own last layer, so the tools above are not downloaded again.
# Move the version into tools.lock.env at the next full rebuild.
RUN python3 -m venv /opt/venvs/agentic-radar \
 && /opt/venvs/agentic-radar/bin/pip install --no-cache-dir "agentic-radar==0.14.2"

COPY pyproject.toml /opt/harness/
COPY rtharness /opt/harness/rtharness
RUN python3 -m venv /opt/venvs/harness \
 && /opt/venvs/harness/bin/pip install --no-cache-dir /opt/harness \
 && ln -s /opt/venvs/harness/bin/harness /usr/local/bin/harness

# Non-root. The id can be matched to the owner of the mounted reports folder.
ARG UID=1001
RUN useradd -o -m -u "$UID" harness
USER harness
WORKDIR /work
ENTRYPOINT ["harness"]
